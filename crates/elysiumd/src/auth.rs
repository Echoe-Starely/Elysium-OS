use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const SESSION_COOKIE_NAME: &str = "elysium_session";
pub const CSRF_HEADER_NAME: &str = "x-elysium-csrf";
pub const MIN_PASSWORD_ITERATIONS: u32 = 100_000;
pub const SESSION_IDLE_SECONDS: u64 = 30 * 60;
pub const SESSION_ABSOLUTE_SECONDS: u64 = 12 * 60 * 60;
const MAX_USERNAME_BYTES: usize = 64;
const MAX_PASSWORD_BYTES: usize = 1024;
const MIN_PASSWORD_CHARS: usize = 6;
const DEFAULT_ADMIN_USERNAME: &str = "Elysium";
const MAX_SESSIONS: usize = 32;

#[path = "auth_package_dispatch.rs"]
mod package_dispatch;
pub use package_dispatch::PackageDispatch;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Capability {
    SystemRead,
    SystemUpdateWrite,
    ContainersWrite,
    NetworkRead,
    NetworkWrite,
    PackageWrite,
}

impl Capability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemRead => "system.read",
            Self::SystemUpdateWrite => "system.update.write",
            Self::ContainersWrite => "containers.write",
            Self::NetworkRead => "network.read",
            Self::NetworkWrite => "network.write",
            Self::PackageWrite => "package.write",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "system.read" => Some(Self::SystemRead),
            "system.update.write" => Some(Self::SystemUpdateWrite),
            "containers.write" => Some(Self::ContainersWrite),
            "network.read" => Some(Self::NetworkRead),
            "network.write" => Some(Self::NetworkWrite),
            "package.write" => Some(Self::PackageWrite),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct AuthHttpResponse {
    pub status: u16,
    pub body: Value,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy)]
pub struct AuthRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub content_type: Option<&'a str>,
    pub host: Option<&'a str>,
    pub origin: Option<&'a str>,
    pub cookie: Option<&'a str>,
    pub csrf_token: Option<&'a str>,
    pub body: &'a [u8],
}

pub trait AuthenticationService: Send + Sync {
    fn enabled(&self) -> bool;
    fn handle(&self, request: AuthRequest<'_>) -> AuthHttpResponse;
    fn authorize(
        &self,
        request: AuthRequest<'_>,
        capability: Capability,
    ) -> Result<(), AuthHttpResponse>;
    fn prepare_package_dispatch(
        &self,
        _request: AuthRequest<'_>,
    ) -> Result<PackageDispatch<'_>, AuthHttpResponse> {
        Err(response(
            503,
            json!({"error":"package_dispatch_unavailable"}),
        ))
    }
}

#[derive(Debug, Default)]
pub struct DisabledAuthenticationService;

impl AuthenticationService for DisabledAuthenticationService {
    fn enabled(&self) -> bool {
        false
    }

    fn handle(&self, request: AuthRequest<'_>) -> AuthHttpResponse {
        if request.method == "GET" && request.path == "/api/v1/auth/setup" {
            return response(200, json!({ "setupRequired": false }));
        }
        if request.method == "GET" && request.path == "/api/v1/auth/session" {
            return response(
                200,
                json!({
                    "schemaVersion": 1,
                    "enabled": false,
                    "authenticated": false,
                    "username": null,
                    "capabilities": [],
                    "csrfToken": null,
                    "expiresAt": null
                }),
            );
        }
        response(
            503,
            json!({ "error": "authentication_unavailable", "message": "authentication is disabled" }),
        )
    }

    fn authorize(
        &self,
        _request: AuthRequest<'_>,
        capability: Capability,
    ) -> Result<(), AuthHttpResponse> {
        if capability == Capability::ContainersWrite {
            return Err(response(503, json!({"error":"authentication_required"})));
        }
        if capability == Capability::PackageWrite {
            return Err(response(
                503,
                json!({ "error": "authentication_required", "message": "package changes require an authenticated session" }),
            ));
        }
        Ok(())
    }
}

pub trait AuthClock: Send + Sync {
    fn now_epoch_seconds(&self) -> Result<u64, String>;
}

#[derive(Debug, Default)]
pub struct SystemAuthClock;

impl AuthClock for SystemAuthClock {
    fn now_epoch_seconds(&self) -> Result<u64, String> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .map_err(|error| format!("system clock is before Unix epoch: {error}"))
    }
}

pub trait SecureRandom: Send + Sync {
    fn fill(&self, destination: &mut [u8]) -> io::Result<()>;
}

#[derive(Debug, Default)]
pub struct SystemSecureRandom;

#[cfg(unix)]
impl SecureRandom for SystemSecureRandom {
    fn fill(&self, destination: &mut [u8]) -> io::Result<()> {
        use std::io::Read;
        fs::File::open("/dev/urandom")?.read_exact(destination)
    }
}

#[cfg(windows)]
impl SecureRandom for SystemSecureRandom {
    fn fill(&self, destination: &mut [u8]) -> io::Result<()> {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                algorithm: *mut core::ffi::c_void,
                buffer: *mut u8,
                length: u32,
                flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x00000002;
        let length = u32::try_from(destination.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "random request is too large")
        })?;
        // SAFETY: BCryptGenRandom accepts a writable buffer of the supplied length. The null
        // algorithm handle is required with BCRYPT_USE_SYSTEM_PREFERRED_RNG.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                destination.as_mut_ptr(),
                length,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "Windows secure random failed with status {status}"
            )))
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PasswordCredential {
    pub schema_version: u8,
    pub username: String,
    pub algorithm: String,
    pub iterations: u32,
    pub salt_hex: String,
    pub password_hash_hex: String,
    pub capabilities: Vec<String>,
}

impl fmt::Debug for PasswordCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasswordCredential")
            .field("schema_version", &self.schema_version)
            .field("username", &self.username)
            .field("algorithm", &self.algorithm)
            .field("iterations", &self.iterations)
            .field("credentials", &"<redacted>")
            .field("capabilities", &self.capabilities)
            .finish()
    }
}

impl PasswordCredential {
    pub fn create_admin(password: &[u8], random: &dyn SecureRandom) -> Result<Self, String> {
        if !std::str::from_utf8(password).is_ok_and(valid_new_password) {
            return Err(format!(
                "administrator password must be valid UTF-8, contain at least {MIN_PASSWORD_CHARS} characters and at most {MAX_PASSWORD_BYTES} bytes, and have no line breaks or null characters"
            ));
        }
        let mut credential = Self {
            schema_version: 1,
            username: DEFAULT_ADMIN_USERNAME.to_owned(),
            algorithm: "pbkdf2-sha256".to_owned(),
            iterations: MIN_PASSWORD_ITERATIONS,
            salt_hex: String::new(),
            password_hash_hex: String::new(),
            capabilities: vec![
                Capability::SystemRead.as_str().to_owned(),
                Capability::SystemUpdateWrite.as_str().to_owned(),
                Capability::ContainersWrite.as_str().to_owned(),
                Capability::NetworkRead.as_str().to_owned(),
                Capability::NetworkWrite.as_str().to_owned(),
            ],
        };
        credential.set_password(password, random)?;
        credential.validate()?;
        Ok(credential)
    }

    fn set_password(&mut self, password: &[u8], random: &dyn SecureRandom) -> Result<(), String> {
        let mut salt = [0_u8; 16];
        random
            .fill(&mut salt)
            .map_err(|error| format!("cannot generate authentication credential: {error}"))?;
        let mut hash = pbkdf2_sha256(password, &salt, self.iterations);
        self.salt_hex = encode_hex(&salt);
        self.password_hash_hex = encode_hex(&hash);
        hash.fill(0);
        Ok(())
    }

    pub fn write_new(&self, path: impl AsRef<Path>) -> Result<(), String> {
        self.validate()?;
        let path = path.as_ref();
        let parent = path
            .parent()
            .filter(|value| !value.as_os_str().is_empty())
            .ok_or_else(|| "authentication credential path has no parent directory".to_owned())?;
        if !parent.is_dir() {
            return Err("authentication credential parent directory does not exist".to_owned());
        }

        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .map_err(|error| format!("cannot create authentication credential: {error}"))?;
        let result = (|| {
            serde_json::to_writer_pretty(&mut file, self)
                .map_err(|error| format!("cannot serialize authentication credential: {error}"))?;
            file.write_all(b"\n")
                .map_err(|error| format!("cannot finish authentication credential: {error}"))?;
            file.sync_all()
                .map_err(|error| format!("cannot persist authentication credential: {error}"))
        })();
        if result.is_err() {
            drop(file);
            let _ = fs::remove_file(path);
        }
        result
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let metadata = fs::metadata(path)
            .map_err(|error| format!("cannot read authentication credential metadata: {error}"))?;
        if !metadata.is_file() {
            return Err("authentication credential is not a regular file".to_owned());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.mode() & 0o077 != 0 {
                return Err(
                    "authentication credential must not be accessible by group or other users"
                        .to_owned(),
                );
            }
        }
        let bytes = fs::read(path)
            .map_err(|error| format!("cannot read authentication credential: {error}"))?;
        Self::from_record(&bytes)
    }

    pub(crate) fn from_record(bytes: &[u8]) -> Result<Self, String> {
        let credential: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("authentication credential is invalid: {error}"))?;
        credential.validate()?;
        Ok(credential)
    }

    fn validate(&self) -> Result<(), String> {
        if self.schema_version != 1
            || self.algorithm != "pbkdf2-sha256"
            || self.username.is_empty()
            || self.username.len() > MAX_USERNAME_BYTES
            || self.iterations < MIN_PASSWORD_ITERATIONS
        {
            return Err("authentication credential parameters are invalid".to_owned());
        }
        let salt = decode_hex(&self.salt_hex)?;
        let hash = decode_hex(&self.password_hash_hex)?;
        if salt.len() < 16 || hash.len() != 32 {
            return Err("authentication credential material has an invalid length".to_owned());
        }
        if self.capabilities.is_empty()
            || self
                .capabilities
                .iter()
                .any(|value| Capability::parse(value).is_none())
        {
            return Err("authentication credential capabilities are invalid".to_owned());
        }
        Ok(())
    }

    fn verify(&self, username: &str, password: &[u8]) -> bool {
        let salt = decode_hex(&self.salt_hex).unwrap_or_default();
        let expected = decode_hex(&self.password_hash_hex).unwrap_or_default();
        let actual = pbkdf2_sha256(password, &salt, self.iterations);
        constant_time_eq(username.as_bytes(), self.username.as_bytes())
            && constant_time_eq(&actual, &expected)
    }

    fn parsed_capabilities(&self) -> Vec<Capability> {
        self.capabilities
            .iter()
            .filter_map(|value| Capability::parse(value))
            .collect()
    }
}

fn valid_new_password(password: &str) -> bool {
    password.len() <= MAX_PASSWORD_BYTES
        && password.chars().take(MIN_PASSWORD_CHARS).count() == MIN_PASSWORD_CHARS
        && !password.contains(['\r', '\n', '\0'])
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(value, "{byte:02x}");
    }
    value
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LoginBody {
    username: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetupBody {
    password: String,
    confirmation: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChangeLoginBody {
    current_password: String,
    username: Option<String>,
    new_password: Option<String>,
}

#[derive(Debug, Clone)]
struct Session {
    generation: u64,
    username: String,
    csrf_token: String,
    capabilities: Vec<Capability>,
    issued_at: u64,
    last_seen_at: u64,
}

#[derive(Debug, Default)]
struct AuthState {
    credential: Option<PasswordCredential>,
    sessions: HashMap<String, Session>,
    next_generation: u64,
    failed_attempts: u8,
    blocked_until: u64,
}

impl AuthState {
    fn verify_password(
        &mut self,
        now: u64,
        username: &str,
        password: &[u8],
    ) -> Result<(), AuthHttpResponse> {
        if self.blocked_until > now {
            return Err(response(
                429,
                json!({ "error": "login_temporarily_blocked", "message": "too many failed login attempts; try again shortly" }),
            ));
        }
        let credential = self.credential.as_ref().ok_or_else(unauthenticated)?;
        if !credential.verify(username, password) {
            self.failed_attempts = self.failed_attempts.saturating_add(1);
            if self.failed_attempts >= 5 {
                self.failed_attempts = 0;
                self.blocked_until = now.saturating_add(30);
            }
            return Err(invalid_credentials());
        }
        self.failed_attempts = 0;
        self.blocked_until = 0;
        Ok(())
    }
}

pub struct LocalAuthenticationService<C, R> {
    credential_path: Option<PathBuf>,
    preview_package_write: bool,
    clock: C,
    random: R,
    secure_cookie: bool,
    state: Mutex<AuthState>,
}

impl<C, R> fmt::Debug for LocalAuthenticationService<C, R> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LocalAuthenticationService")
            .field("secure_cookie", &self.secure_cookie)
            .finish_non_exhaustive()
    }
}

impl<C, R> LocalAuthenticationService<C, R> {
    pub fn new(credential: PasswordCredential, clock: C, random: R, secure_cookie: bool) -> Self {
        Self::with_credential(Some(credential), None, clock, random, secure_cookie)
    }

    pub fn with_preview_package_write(mut self, enabled: bool) -> Self {
        self.preview_package_write = enabled;
        self
    }

    pub fn from_credential_file(
        path: PathBuf,
        allow_setup: bool,
        clock: C,
        random: R,
        secure_cookie: bool,
    ) -> Result<Self, String> {
        let path = std::path::absolute(path).map_err(|error| error.to_string())?;
        let (path, credential) = match fs::symlink_metadata(&path) {
            Err(error) if allow_setup && error.kind() == io::ErrorKind::NotFound => (path, None),
            _ => {
                let path = fs::canonicalize(path).map_err(|error| error.to_string())?;
                let credential = PasswordCredential::load(&path)?;
                (path, Some(credential))
            }
        };
        Ok(Self::with_credential(
            credential,
            Some(path),
            clock,
            random,
            secure_cookie,
        ))
    }

    fn with_credential(
        credential: Option<PasswordCredential>,
        credential_path: Option<PathBuf>,
        clock: C,
        random: R,
        secure_cookie: bool,
    ) -> Self {
        Self {
            credential_path,
            preview_package_write: false,
            clock,
            random,
            secure_cookie,
            state: Mutex::new(AuthState {
                credential,
                ..AuthState::default()
            }),
        }
    }
}

impl<C, R> AuthenticationService for LocalAuthenticationService<C, R>
where
    C: AuthClock,
    R: SecureRandom,
{
    fn enabled(&self) -> bool {
        true
    }

    fn prepare_package_dispatch(
        &self,
        request: AuthRequest<'_>,
    ) -> Result<PackageDispatch<'_>, AuthHttpResponse> {
        LocalAuthenticationService::prepare_package_dispatch(self, request)
    }

    fn handle(&self, request: AuthRequest<'_>) -> AuthHttpResponse {
        match (request.method, request.path) {
            ("GET", "/api/v1/auth/setup") => self.setup_status(),
            ("POST", "/api/v1/auth/setup") => {
                self.setup_password(request).unwrap_or_else(|error| error)
            }
            ("GET", "/api/v1/auth/session") => self.session(request.cookie),
            ("POST", "/api/v1/auth/login") => self.login(request),
            ("POST", "/api/v1/auth/logout") => self.logout(request),
            ("POST", "/api/v1/auth/credentials") => {
                self.change_login(request).unwrap_or_else(|error| error)
            }
            _ => response(
                404,
                json!({ "error": "not_found", "message": "unknown authentication endpoint" }),
            ),
        }
    }

    fn authorize(
        &self,
        request: AuthRequest<'_>,
        capability: Capability,
    ) -> Result<(), AuthHttpResponse> {
        let now = self.now()?;
        let mut state = self.state.lock().map_err(|_| internal_auth_error())?;
        authorize_session(&mut state, now, request, capability)?;
        Ok(())
    }
}

impl<C, R> LocalAuthenticationService<C, R>
where
    C: AuthClock,
    R: SecureRandom,
{
    fn now(&self) -> Result<u64, AuthHttpResponse> {
        self.clock
            .now_epoch_seconds()
            .map_err(|_| internal_auth_error())
    }

    fn setup_status(&self) -> AuthHttpResponse {
        match self.state.lock() {
            Ok(state) => response(200, json!({ "setupRequired": state.credential.is_none() })),
            Err(_) => internal_auth_error(),
        }
    }

    fn setup_password(
        &self,
        request: AuthRequest<'_>,
    ) -> Result<AuthHttpResponse, AuthHttpResponse> {
        require_same_origin(request.host, request.origin)?;
        require_json(request.content_type)?;
        let mut state = self.state.lock().map_err(|_| internal_auth_error())?;
        if state.credential.is_some() {
            return Err(setup_already_complete());
        }
        let path = self
            .credential_path
            .as_deref()
            .ok_or_else(internal_auth_error)?;
        let body =
            serde_json::from_slice::<SetupBody>(request.body).map_err(|_| invalid_password())?;
        let mut confirmation = body.confirmation.into_bytes();
        let valid = body.password.as_bytes() == confirmation && valid_new_password(&body.password);
        confirmation.fill(0);
        let mut password = body.password.into_bytes();
        let credential = valid.then(|| PasswordCredential::create_admin(&password, &self.random));
        password.fill(0);
        let credential = credential
            .ok_or_else(invalid_password)?
            .map_err(|_| internal_auth_error())?;
        match self.persist_credential(path, &credential, false) {
            Ok(()) => {
                state.credential = Some(credential);
                Ok(response(201, json!({ "setupRequired": false })))
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                state.credential =
                    Some(PasswordCredential::load(path).map_err(|_| internal_auth_error())?);
                Err(setup_already_complete())
            }
            Err(error) => Err(credential_persist_error(error)),
        }
    }

    fn change_login(&self, request: AuthRequest<'_>) -> Result<AuthHttpResponse, AuthHttpResponse> {
        require_json(request.content_type)?;
        let mut state = self.state.lock().map_err(|_| internal_auth_error())?;
        let now = self.now()?;
        let username = authorize_session(&mut state, now, request, Capability::SystemRead)?
            .username
            .clone();
        let path = self
            .credential_path
            .as_deref()
            .ok_or_else(internal_auth_error)?;
        let body = serde_json::from_slice::<ChangeLoginBody>(request.body)
            .map_err(|_| invalid_login_change())?;
        if body.username.is_none() && body.new_password.is_none()
            || body.username.as_deref().is_some_and(|name| {
                name.is_empty()
                    || name.len() > MAX_USERNAME_BYTES
                    || name != name.trim()
                    || name.chars().any(char::is_control)
            })
            || body.current_password.is_empty()
            || body.current_password.len() > MAX_PASSWORD_BYTES
        {
            return Err(invalid_login_change());
        }
        if body
            .new_password
            .as_deref()
            .is_some_and(|value| !valid_new_password(value))
        {
            return Err(invalid_password());
        }
        let mut password = body.current_password.into_bytes();
        let verified = state.verify_password(now, &username, &password);
        password.fill(0);
        verified.map_err(|error| {
            if error.status == 401 {
                response(403, json!({ "error": "invalid_current_password", "message": "the current password is incorrect" }))
            } else {
                error
            }
        })?;
        let mut credential = state.credential.clone().ok_or_else(internal_auth_error)?;
        if let Some(username) = body.username {
            credential.username = username;
        }
        if let Some(password) = body.new_password {
            let mut password = password.into_bytes();
            let result = credential.set_password(&password, &self.random);
            password.fill(0);
            result.map_err(|_| internal_auth_error())?;
        }
        self.persist_credential(path, &credential, true)
            .map_err(credential_persist_error)?;
        state.credential = Some(credential);
        state.sessions.clear();
        Ok(with_cookie(
            anonymous_session(),
            expired_session_cookie_header(self.secure_cookie),
        ))
    }

    fn persist_credential(
        &self,
        path: &Path,
        credential: &PasswordCredential,
        replace: bool,
    ) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        let _mutation = if path == Path::new("/etc/elysium/auth/admin.json") {
            Some(crate::system_mutation::Shared::acquire()?)
        } else {
            None
        };
        let mut random = [0_u8; 16];
        self.random.fill(&mut random)?;
        let staged = path.with_file_name(format!(".auth-{}.tmp", encode_hex(&random)));
        credential.write_new(&staged).map_err(io::Error::other)?;
        let result = if replace {
            fs::rename(&staged, path)
        } else {
            fs::hard_link(&staged, path)
        };
        if !replace || result.is_err() {
            let _ = fs::remove_file(&staged);
        }
        result?;
        #[cfg(unix)]
        if fs::File::open(path.parent().expect("absolute credential path"))
            .and_then(|directory| directory.sync_all())
            .is_err()
        {
            // The new credential is already visible. Keep live and on-disk credentials in sync.
            eprintln!("could not sync the authentication credential directory");
        }
        Ok(())
    }

    fn session(&self, cookie: Option<&str>) -> AuthHttpResponse {
        let Ok(now) = self.now() else {
            return internal_auth_error();
        };
        let Ok(mut state) = self.state.lock() else {
            return internal_auth_error();
        };
        prune_expired(&mut state.sessions, now);
        let Some(token) = session_cookie(cookie) else {
            return anonymous_session();
        };
        let Some(session) = state.sessions.get_mut(token) else {
            return anonymous_session();
        };
        session.last_seen_at = now;
        session_response(session)
    }

    fn login(&self, request: AuthRequest<'_>) -> AuthHttpResponse {
        if let Err(error) = require_json(request.content_type) {
            return error;
        }
        if let Err(error) = require_same_origin(request.host, request.origin) {
            return error;
        }
        let login = match serde_json::from_slice::<LoginBody>(request.body) {
            Ok(value)
                if !value.username.is_empty()
                    && value.username.len() <= MAX_USERNAME_BYTES
                    && !value.password.is_empty()
                    && value.password.len() <= MAX_PASSWORD_BYTES =>
            {
                value
            }
            _ => return invalid_credentials(),
        };
        let username = login.username;
        let mut password = login.password.into_bytes();
        let Ok(now) = self.now() else {
            password.fill(0);
            return internal_auth_error();
        };
        let Ok(mut state) = self.state.lock() else {
            password.fill(0);
            return internal_auth_error();
        };
        prune_expired(&mut state.sessions, now);
        let verified = state.verify_password(now, &username, &password);
        password.fill(0);
        if let Err(error) = verified {
            return error;
        }
        let mut capabilities = state
            .credential
            .as_ref()
            .expect("verified credential")
            .parsed_capabilities();
        if self.preview_package_write
            && capabilities.contains(&Capability::SystemRead)
            && capabilities.contains(&Capability::NetworkWrite)
            && !capabilities.contains(&Capability::PackageWrite)
        {
            capabilities.push(Capability::PackageWrite);
        }
        while state.sessions.len() >= MAX_SESSIONS {
            let Some(oldest) = state
                .sessions
                .iter()
                .min_by_key(|(_, session)| session.last_seen_at)
                .map(|(token, _)| token.clone())
            else {
                break;
            };
            state.sessions.remove(&oldest);
        }
        let mut token_bytes = [0_u8; 32];
        let mut csrf_bytes = [0_u8; 32];
        if self.random.fill(&mut token_bytes).is_err() || self.random.fill(&mut csrf_bytes).is_err()
        {
            return internal_auth_error();
        }
        let token = base64url(&token_bytes);
        let Some(generation) = state.next_generation.checked_add(1) else {
            return internal_auth_error();
        };
        state.next_generation = generation;
        let session = Session {
            generation,
            username,
            csrf_token: base64url(&csrf_bytes),
            capabilities,
            issued_at: now,
            last_seen_at: now,
        };
        let result = session_response(&session);
        state.sessions.insert(token.clone(), session);
        with_cookie(result, session_cookie_header(&token, self.secure_cookie))
    }

    fn logout(&self, request: AuthRequest<'_>) -> AuthHttpResponse {
        if let Err(error) = require_json(request.content_type) {
            return error;
        }
        if let Err(error) = self.authorize(request, Capability::SystemRead) {
            return error;
        }
        let Some(token) = session_cookie(request.cookie) else {
            return unauthenticated();
        };
        let Ok(mut state) = self.state.lock() else {
            return internal_auth_error();
        };
        state.sessions.remove(token);
        with_cookie(
            anonymous_session(),
            expired_session_cookie_header(self.secure_cookie),
        )
    }
}

fn authorize_session<'s>(
    state: &'s mut AuthState,
    now: u64,
    request: AuthRequest<'_>,
    capability: Capability,
) -> Result<&'s mut Session, AuthHttpResponse> {
    let token = session_cookie(request.cookie).ok_or_else(unauthenticated)?;
    prune_expired(&mut state.sessions, now);
    let session = state.sessions.get_mut(token).ok_or_else(unauthenticated)?;
    if !session.capabilities.contains(&capability) {
        return Err(response(
            403,
            json!({"error":"capability_required", "message":"the session does not have the required capability", "requiredCapability":capability.as_str()}),
        ));
    }
    if request.method != "GET" {
        require_same_origin(request.host, request.origin)?;
        if !constant_time_eq(
            request.csrf_token.unwrap_or_default().as_bytes(),
            session.csrf_token.as_bytes(),
        ) {
            return Err(response(
                403,
                json!({"error":"csrf_rejected", "message":"the request verification token is missing or invalid"}),
            ));
        }
    }
    session.last_seen_at = now;
    Ok(session)
}

fn require_json(content_type: Option<&str>) -> Result<(), AuthHttpResponse> {
    if content_type.is_some_and(|value| value.split(';').next() == Some("application/json")) {
        Ok(())
    } else {
        Err(response(
            415,
            json!({ "error": "json_required", "message": "authentication changes require application/json" }),
        ))
    }
}

fn require_same_origin(host: Option<&str>, origin: Option<&str>) -> Result<(), AuthHttpResponse> {
    let valid = host
        .filter(|value| valid_authority(value))
        .zip(origin)
        .is_some_and(|(host, origin)| {
            origin
                .strip_prefix("http://")
                .or_else(|| origin.strip_prefix("https://"))
                .is_some_and(|authority| {
                    valid_authority(authority) && authority.eq_ignore_ascii_case(host)
                })
        });
    if valid {
        Ok(())
    } else {
        Err(response(
            403,
            json!({ "error": "origin_rejected", "message": "the request origin does not match this device" }),
        ))
    }
}

fn valid_authority(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value.bytes().all(|byte| {
            !byte.is_ascii_whitespace() && !matches!(byte, b'/' | b'\\' | b'@' | b'#' | b'?')
        })
}

pub(crate) fn session_cookie(cookie: Option<&str>) -> Option<&str> {
    cookie?.split(';').find_map(|item| {
        let (name, value) = item.trim().split_once('=')?;
        (name == SESSION_COOKIE_NAME
            && value.len() == 43
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
        .then_some(value)
    })
}

fn prune_expired(sessions: &mut HashMap<String, Session>, now: u64) {
    sessions.retain(|_, session| {
        now.saturating_sub(session.last_seen_at) < SESSION_IDLE_SECONDS
            && now.saturating_sub(session.issued_at) < SESSION_ABSOLUTE_SECONDS
    });
}

fn session_response(session: &Session) -> AuthHttpResponse {
    response(
        200,
        json!({
            "schemaVersion": 1,
            "enabled": true,
            "authenticated": true,
            "username": session.username,
            "capabilities": session.capabilities.iter().map(|value| value.as_str()).collect::<Vec<_>>(),
            "csrfToken": session.csrf_token,
            "expiresAt": session.issued_at.saturating_add(SESSION_ABSOLUTE_SECONDS)
        }),
    )
}

fn anonymous_session() -> AuthHttpResponse {
    response(
        200,
        json!({
            "schemaVersion": 1,
            "enabled": true,
            "authenticated": false,
            "username": null,
            "capabilities": [],
            "csrfToken": null,
            "expiresAt": null
        }),
    )
}

fn session_cookie_header(token: &str, secure: bool) -> String {
    format!(
        "{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_ABSOLUTE_SECONDS}{}",
        if secure { "; Secure" } else { "" }
    )
}

fn expired_session_cookie_header(secure: bool) -> String {
    format!(
        "{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
        if secure { "; Secure" } else { "" }
    )
}

fn with_cookie(mut value: AuthHttpResponse, cookie: String) -> AuthHttpResponse {
    value.headers.push(("Set-Cookie".to_owned(), cookie));
    value
}

fn response(status: u16, body: Value) -> AuthHttpResponse {
    AuthHttpResponse {
        status,
        body,
        headers: Vec::new(),
    }
}

fn unauthenticated() -> AuthHttpResponse {
    response(
        401,
        json!({ "error": "authentication_required", "message": "sign in to continue" }),
    )
}

fn invalid_credentials() -> AuthHttpResponse {
    response(
        401,
        json!({ "error": "invalid_credentials", "message": "the username or password is incorrect" }),
    )
}

fn setup_already_complete() -> AuthHttpResponse {
    response(
        409,
        json!({ "error": "setup_already_complete", "message": "the initial login password has already been set" }),
    )
}

fn invalid_password() -> AuthHttpResponse {
    response(
        400,
        json!({ "error": "invalid_password", "message": "the new password or confirmation is invalid" }),
    )
}

fn invalid_login_change() -> AuthHttpResponse {
    response(
        400,
        json!({ "error": "invalid_login_change", "message": "valid login details and the current password are required" }),
    )
}

fn internal_auth_error() -> AuthHttpResponse {
    response(
        503,
        json!({ "error": "authentication_unavailable", "message": "authentication is temporarily unavailable" }),
    )
}
fn credential_persist_error(error: io::Error) -> AuthHttpResponse {
    if error.kind() == io::ErrorKind::WouldBlock {
        response(
            409,
            json!({"error":"system_change_busy","message":"finish or cancel the pending system update first"}),
        )
    } else {
        internal_auth_error()
    }
}

fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut first_input = Vec::with_capacity(salt.len() + 4);
    first_input.extend_from_slice(salt);
    first_input.extend_from_slice(&1_u32.to_be_bytes());
    let mut current = hmac_sha256(password, &first_input);
    let mut output = current;
    for _ in 1..iterations {
        current = hmac_sha256(password, &current);
        for (destination, value) in output.iter_mut().zip(current) {
            *destination ^= value;
        }
    }
    current.fill(0);
    output
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut normalized = [0_u8; BLOCK];
    if key.len() > BLOCK {
        normalized[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36_u8; BLOCK];
    let mut outer_pad = [0x5c_u8; BLOCK];
    for index in 0..BLOCK {
        inner_pad[index] ^= normalized[index];
        outer_pad[index] ^= normalized[index];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut difference = left.len() ^ right.len();
    let maximum = left.len().max(right.len());
    for index in 0..maximum {
        let left_byte = left.get(index).copied().unwrap_or_default();
        let right_byte = right.get(index).copied().unwrap_or_default();
        difference |= usize::from(left_byte ^ right_byte);
    }
    difference == 0
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("authentication credential contains invalid hexadecimal data".to_owned());
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).map_err(|error| error.to_string())?;
            u8::from_str_radix(text, 16).map_err(|error| error.to_string())
        })
        .collect()
}

fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let value = (u32::from(chunk[0]) << 16)
            | (u32::from(chunk.get(1).copied().unwrap_or_default()) << 8)
            | u32::from(chunk.get(2).copied().unwrap_or_default());
        output.push(ALPHABET[((value >> 18) & 0x3f) as usize] as char);
        output.push(ALPHABET[((value >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            output.push(ALPHABET[((value >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            output.push(ALPHABET[(value & 0x3f) as usize] as char);
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Clock(AtomicU64);
    impl Clock {
        fn new(now: u64) -> Self {
            Self(AtomicU64::new(now))
        }
        fn set(&self, now: u64) {
            self.0.store(now, Ordering::Relaxed);
        }
    }
    impl AuthClock for Clock {
        fn now_epoch_seconds(&self) -> Result<u64, String> {
            Ok(self.0.load(Ordering::Relaxed))
        }
    }

    struct Random(AtomicU64);
    impl Random {
        fn new() -> Self {
            Self(AtomicU64::new(0))
        }
    }
    impl SecureRandom for Random {
        fn fill(&self, destination: &mut [u8]) -> io::Result<()> {
            let seed = self.0.fetch_add(1, Ordering::Relaxed) as u8;
            for (index, byte) in destination.iter_mut().enumerate() {
                *byte = seed.wrapping_add(index as u8);
            }
            Ok(())
        }
    }

    fn credential(capabilities: &[&str]) -> PasswordCredential {
        let salt = [7_u8; 16];
        PasswordCredential {
            schema_version: 1,
            username: "admin".to_owned(),
            algorithm: "pbkdf2-sha256".to_owned(),
            iterations: 2,
            salt_hex: salt.iter().map(|byte| format!("{byte:02x}")).collect(),
            password_hash_hex: pbkdf2_sha256(b"correct horse", &salt, 2)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
            capabilities: capabilities
                .iter()
                .map(|value| (*value).to_owned())
                .collect(),
        }
    }

    fn request<'a>(method: &'a str, path: &'a str, body: &'a [u8]) -> AuthRequest<'a> {
        AuthRequest {
            method,
            path,
            content_type: Some("application/json"),
            host: Some("router.local"),
            origin: Some("http://router.local"),
            cookie: None,
            csrf_token: None,
            body,
        }
    }

    fn login(service: &LocalAuthenticationService<Clock, Random>) -> (String, String) {
        let response = service.handle(request(
            "POST",
            "/api/v1/auth/login",
            br#"{"username":"admin","password":"correct horse"}"#,
        ));
        assert_eq!(response.status, 200);
        let cookie = response.headers[0].1.split(';').next().unwrap().to_owned();
        let csrf = response.body["csrfToken"].as_str().unwrap().to_owned();
        (cookie, csrf)
    }

    #[test]
    fn pbkdf2_matches_known_sha256_vector() {
        assert_eq!(
            pbkdf2_sha256(b"password", b"salt", 2),
            decode_hex("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")
                .unwrap()
                .as_slice()
        );
    }

    fn dispatch_body() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "intent":{"action":"install","package":"libxtables12"},
            "expectedPlanId":format!("tx-{}", "a".repeat(64))
        }))
        .unwrap()
    }

    fn dispatch_request<'a>(body: &'a [u8], cookie: &'a str, csrf: &'a str) -> AuthRequest<'a> {
        let mut r = request("POST", "/api/v1/ecosystem/plan-review", body);
        r.cookie = Some(cookie);
        r.csrf_token = Some(csrf);
        r
    }

    #[test]
    fn package_dispatch_binds_original_intent_and_plan_without_refreshing_idle() {
        let service = LocalAuthenticationService::new(
            credential(&["system.read", "package.write"]),
            Clock::new(100),
            Random::new(),
            false,
        );
        let (cookie, csrf) = login(&service);
        let body = dispatch_body();
        let grant = service
            .prepare_package_dispatch(dispatch_request(&body, &cookie, &csrf))
            .unwrap();
        service.clock.set(129);
        let result = grant
            .dispatch(|intent, plan| {
                assert_eq!(intent.action, crate::package_preflight::Action::Install);
                assert_eq!(intent.package, "libxtables12");
                assert_eq!(plan, format!("tx-{}", "a".repeat(64)));
                assert!(matches!(
                    service.state.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                ));
                7
            })
            .unwrap();
        assert_eq!(result, 7);
        let state = service.state.lock().unwrap();
        assert_eq!(state.sessions.values().next().unwrap().last_seen_at, 100);
    }

    #[test]
    fn package_dispatch_requires_original_write_policy_and_exact_review_body() {
        let body = dispatch_body();
        for (caps, expected) in [
            (&["system.read"][..], 403),
            (&["network.write"][..], 403),
            (&["package.write"][..], 200),
        ] {
            let service = LocalAuthenticationService::new(
                credential(caps),
                Clock::new(100),
                Random::new(),
                false,
            );
            let (cookie, csrf) = login(&service);
            let mut r = dispatch_request(&body, &cookie, &csrf);
            if expected != 200 {
                assert_eq!(
                    service.prepare_package_dispatch(r).err().unwrap().status,
                    expected
                );
                continue;
            }
            r.csrf_token = None;
            assert_eq!(
                service.prepare_package_dispatch(r).err().unwrap().body["error"],
                "csrf_rejected"
            );
            r.csrf_token = Some(&csrf);
            r.origin = Some("http://attacker.invalid");
            assert_eq!(
                service.prepare_package_dispatch(r).err().unwrap().status,
                403
            );
            r.origin = Some("http://router.local");
            r.method = "GET";
            assert_eq!(
                service.prepare_package_dispatch(r).err().unwrap().status,
                405
            );
            r.method = "POST";
            r.content_type = None;
            assert_eq!(
                service.prepare_package_dispatch(r).err().unwrap().status,
                415
            );
            r.content_type = Some("application/json");
            for invalid in [
                br#"{"intent":{"action":"install","package":"libxtables12"}}"#.as_slice(),
                br#"{"intent":{"action":"install","package":"../etc"},"expectedPlanId":"tx-invalid"}"#,
                br#"{"intent":{"action":"install","package":"libxtables12"},"expectedPlanId":"tx-invalid"}"#,
                br#"{"intent":{"action":"install","package":"libxtables12"},"expectedPlanId":null,"plan":{}}"#,
            ] {
                r.body = invalid;
                assert_eq!(service.prepare_package_dispatch(r).err().unwrap().status, 400);
            }
            r.body = &body;
            assert!(service.prepare_package_dispatch(r).is_ok());
        }
    }

    #[test]
    fn package_dispatch_expiry_rollback_and_absolute_boundary_never_call_begin() {
        for (issue, dispatch) in [
            (100, 130),
            (100, 99),
            (100, 100 + SESSION_IDLE_SECONDS),
            (
                100 + SESSION_ABSOLUTE_SECONDS - 1,
                100 + SESSION_ABSOLUTE_SECONDS,
            ),
        ] {
            let service = LocalAuthenticationService::new(
                credential(&["package.write"]),
                Clock::new(100),
                Random::new(),
                false,
            );
            let (cookie, csrf) = login(&service);
            let body = dispatch_body();
            if issue != 100 {
                // Keep the original session live near its absolute boundary.
                service
                    .state
                    .lock()
                    .unwrap()
                    .sessions
                    .values_mut()
                    .next()
                    .unwrap()
                    .last_seen_at = issue;
            }
            service.clock.set(issue);
            let grant = service
                .prepare_package_dispatch(dispatch_request(&body, &cookie, &csrf))
                .unwrap();
            service.clock.set(dispatch);
            assert_eq!(
                grant
                    .dispatch(|_, _| panic!("expired dispatch ran"))
                    .unwrap_err()
                    .status,
                401
            );
        }
    }

    #[test]
    fn package_dispatch_logout_and_reissued_same_cookie_cannot_revive_old_grant() {
        let service = LocalAuthenticationService::new(
            credential(&["system.read", "package.write"]),
            Clock::new(100),
            Random::new(),
            false,
        );
        let (cookie, csrf) = login(&service);
        let body = dispatch_body();
        let grant = service
            .prepare_package_dispatch(dispatch_request(&body, &cookie, &csrf))
            .unwrap();
        let mut logout = dispatch_request(b"{}", &cookie, &csrf);
        logout.path = "/api/v1/auth/logout";
        assert_eq!(service.handle(logout).status, 200);
        // Reproduce even an RNG collision in the same wall-clock second.
        service.random.0.store(0, Ordering::Relaxed);
        let (again, again_csrf) = login(&service);
        assert_eq!((&cookie, &csrf), (&again, &again_csrf));
        assert_eq!(
            grant
                .dispatch(|_, _| panic!("revoked generation ran"))
                .unwrap_err()
                .status,
            401
        );
        assert!(
            service
                .prepare_package_dispatch(dispatch_request(&body, &again, &again_csrf))
                .unwrap()
                .dispatch(|_, _| ())
                .is_ok()
        );
    }

    #[test]
    fn package_dispatch_session_removal_capability_loss_and_generation_exhaustion_refuse() {
        for mutation in 0..3 {
            let service = LocalAuthenticationService::new(
                credential(&["package.write"]),
                Clock::new(100),
                Random::new(),
                false,
            );
            let (cookie, csrf) = login(&service);
            let body = dispatch_body();
            let grant = service
                .prepare_package_dispatch(dispatch_request(&body, &cookie, &csrf))
                .unwrap();
            {
                let mut state = service.state.lock().unwrap();
                match mutation {
                    0 => state.sessions.clear(),
                    1 => state
                        .sessions
                        .values_mut()
                        .next()
                        .unwrap()
                        .capabilities
                        .clear(),
                    _ => state.sessions.values_mut().next().unwrap().last_seen_at = 120,
                }
            }
            assert!(
                grant
                    .dispatch(|_, _| panic!("invalid session ran"))
                    .is_err()
            );
        }
        let service = LocalAuthenticationService::new(
            credential(&["package.write"]),
            Clock::new(100),
            Random::new(),
            false,
        );
        service.state.lock().unwrap().next_generation = u64::MAX;
        assert_eq!(
            service
                .handle(request(
                    "POST",
                    "/api/v1/auth/login",
                    br#"{"username":"admin","password":"correct horse"}"#
                ))
                .status,
            503
        );
    }

    #[test]
    fn package_dispatch_callback_failure_does_not_make_second_grant_or_refresh_session() {
        let service = LocalAuthenticationService::new(
            credential(&["package.write"]),
            Clock::new(100),
            Random::new(),
            false,
        );
        let (cookie, csrf) = login(&service);
        let body = dispatch_body();
        let grant = service
            .prepare_package_dispatch(dispatch_request(&body, &cookie, &csrf))
            .unwrap();
        assert_eq!(
            grant
                .dispatch(|_, _| Err::<(), _>("launch failed"))
                .unwrap(),
            Err("launch failed")
        );
        let grant = service
            .prepare_package_dispatch(dispatch_request(&body, &cookie, &csrf))
            .unwrap();
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = grant.dispatch::<()>(|_, _| panic!("trusted initiation unwound"));
        }));
        assert!(failed.is_err());
        assert_eq!(
            service
                .prepare_package_dispatch(dispatch_request(&body, &cookie, &csrf))
                .err()
                .unwrap()
                .status,
            503
        );
    }

    #[test]
    fn package_dispatch_serializes_initiation_with_real_concurrent_logout() {
        use std::sync::mpsc;
        let service = LocalAuthenticationService::new(
            credential(&["system.read", "package.write"]),
            Clock::new(100),
            Random::new(),
            false,
        );
        let (cookie, csrf) = login(&service);
        let body = dispatch_body();
        let first = service
            .prepare_package_dispatch(dispatch_request(&body, &cookie, &csrf))
            .unwrap();
        let second = service
            .prepare_package_dispatch(dispatch_request(&body, &cookie, &csrf))
            .unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (attempt_tx, attempt_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            let initiator = scope.spawn(move || {
                first.dispatch(|_, _| {
                    entered_tx.send(()).unwrap();
                    release_rx
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap();
                })
            });
            entered_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            let logout = dispatch_request(b"{}", &cookie, &csrf);
            let logout = AuthRequest {
                path: "/api/v1/auth/logout",
                ..logout
            };
            let service_ref = &service;
            let revoker = scope.spawn(move || {
                attempt_tx.send(()).unwrap();
                done_tx.send(service_ref.handle(logout).status).unwrap();
            });
            attempt_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            assert!(matches!(
                service.state.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ));
            assert!(matches!(done_rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
            release_tx.send(()).unwrap();
            assert!(initiator.join().unwrap().is_ok());
            assert_eq!(
                done_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap(),
                200
            );
            revoker.join().unwrap();
        });
        assert_eq!(
            second
                .dispatch(|_, _| panic!("logout won before second dispatch"))
                .unwrap_err()
                .status,
            401
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn package_dispatch_initiates_real_child_and_releases_auth_before_child_wait() {
        let service = LocalAuthenticationService::new(
            credential(&["package.write"]),
            Clock::new(100),
            Random::new(),
            false,
        );
        let (cookie, csrf) = login(&service);
        let body = dispatch_body();
        let mut child = service
            .prepare_package_dispatch(dispatch_request(&body, &cookie, &csrf))
            .unwrap()
            .dispatch(|_, _| std::process::Command::new("/bin/true").env_clear().spawn())
            .unwrap()
            .unwrap();
        assert!(service.state.try_lock().is_ok());
        assert!(child.wait().unwrap().success());
    }

    #[test]
    fn login_issues_http_only_same_site_cookie_without_returning_session_token() {
        let service = LocalAuthenticationService::new(
            credential(&["system.read", "network.read", "network.write"]),
            Clock::new(100),
            Random::new(),
            true,
        );
        let response = service.handle(request(
            "POST",
            "/api/v1/auth/login",
            br#"{"username":"admin","password":"correct horse"}"#,
        ));
        assert_eq!(response.status, 200);
        assert_eq!(response.body["authenticated"], true);
        assert!(response.body.get("sessionToken").is_none());
        let cookie = &response.headers[0].1;
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains("Secure"));
    }

    #[test]
    fn write_requires_capability_same_origin_and_csrf_token() {
        let service = LocalAuthenticationService::new(
            credential(&["system.read", "network.read", "network.write"]),
            Clock::new(100),
            Random::new(),
            false,
        );
        let (cookie, csrf) = login(&service);
        let mut write = request("POST", "/api/v1/network/change", b"{}");
        write.cookie = Some(&cookie);
        assert_eq!(
            service
                .authorize(write, Capability::NetworkWrite)
                .unwrap_err()
                .status,
            403
        );
        write.csrf_token = Some(&csrf);
        write.origin = Some("http://attacker.invalid");
        assert_eq!(
            service
                .authorize(write, Capability::NetworkWrite)
                .unwrap_err()
                .status,
            403
        );
        write.origin = Some("http://router.local");
        assert!(service.authorize(write, Capability::NetworkWrite).is_ok());
    }

    #[test]
    fn read_only_session_cannot_modify_network() {
        let service = LocalAuthenticationService::new(
            credential(&["system.read", "network.read"]),
            Clock::new(100),
            Random::new(),
            false,
        );
        let (cookie, csrf) = login(&service);
        let mut read = request("GET", "/api/v1/network/change", b"");
        read.cookie = Some(&cookie);
        assert!(service.authorize(read, Capability::NetworkRead).is_ok());
        let mut write = request("POST", "/api/v1/network/change", b"{}");
        write.cookie = Some(&cookie);
        write.csrf_token = Some(&csrf);
        let error = service
            .authorize(write, Capability::NetworkWrite)
            .unwrap_err();
        assert_eq!(error.status, 403);
        assert_eq!(error.body["requiredCapability"], "network.write");
    }

    #[test]
    fn package_write_is_explicit_independent_and_revoked_with_the_session() {
        assert_eq!(
            DisabledAuthenticationService
                .authorize(
                    request("POST", "/api/v1/ecosystem/packages", b"{}"),
                    Capability::PackageWrite
                )
                .unwrap_err()
                .status,
            503
        );
        for (granted, denied) in [
            (Capability::NetworkWrite, Capability::PackageWrite),
            (Capability::PackageWrite, Capability::NetworkWrite),
        ] {
            let credential = credential(&["system.read", granted.as_str()]);
            // This existing fixture deliberately uses fast PBKDF rounds for
            // policy checks. Production-format loading is tested separately.
            let service =
                LocalAuthenticationService::new(credential, Clock::new(100), Random::new(), false);
            let (cookie, csrf) = login(&service);
            let mut session = request("GET", "/api/v1/auth/session", b"");
            session.cookie = Some(&cookie);
            let response = service.handle(session);
            assert_eq!(response.status, 200);
            assert_eq!(
                response.body["capabilities"],
                json!(["system.read", granted.as_str()])
            );

            // Exercise the authorization primitive; this is not a package
            // execution endpoint or permission to bypass the future executor.
            let mut write = request("POST", "/api/v1/ecosystem/packages", b"{}");
            write.cookie = Some(&cookie);
            write.csrf_token = Some(&csrf);
            let rejection = service.authorize(write, denied).unwrap_err();
            assert_eq!(rejection.status, 403);
            assert_eq!(rejection.body["requiredCapability"], denied.as_str());
            assert!(service.authorize(write, granted).is_ok());
            write.csrf_token = Some("wrong-token");
            assert_eq!(
                service.authorize(write, granted).unwrap_err().body["error"],
                "csrf_rejected"
            );
            write.csrf_token = None;
            assert_eq!(service.authorize(write, granted).unwrap_err().status, 403);
            write.csrf_token = Some(&csrf);
            write.origin = Some("http://attacker.invalid");
            assert_eq!(service.authorize(write, granted).unwrap_err().status, 403);
            write.origin = Some("http://router.local");
            write.path = "/api/v1/auth/logout";
            assert_eq!(service.handle(write).status, 200);
            assert_eq!(service.authorize(write, granted).unwrap_err().status, 401);
        }
    }

    #[test]
    fn logout_and_expiry_revoke_the_session() {
        let service = LocalAuthenticationService::new(
            credential(&["system.read", "network.read", "network.write"]),
            Clock::new(100),
            Random::new(),
            false,
        );
        let (cookie, csrf) = login(&service);
        let mut logout = request("POST", "/api/v1/auth/logout", b"{}");
        logout.cookie = Some(&cookie);
        logout.csrf_token = Some(&csrf);
        assert_eq!(service.handle(logout).status, 200);
        let mut read = request("GET", "/api/v1/network/change", b"");
        read.cookie = Some(&cookie);
        assert_eq!(
            service
                .authorize(read, Capability::NetworkRead)
                .unwrap_err()
                .status,
            401
        );

        let (cookie, _) = login(&service);
        service.clock.set(100 + SESSION_IDLE_SECONDS);
        read.cookie = Some(&cookie);
        assert_eq!(
            service
                .authorize(read, Capability::NetworkRead)
                .unwrap_err()
                .status,
            401
        );
    }

    #[test]
    fn repeated_failed_logins_are_temporarily_blocked() {
        let service = LocalAuthenticationService::new(
            credential(&["system.read"]),
            Clock::new(100),
            Random::new(),
            false,
        );
        for _ in 0..5 {
            assert_eq!(
                service
                    .handle(request(
                        "POST",
                        "/api/v1/auth/login",
                        br#"{"username":"admin","password":"wrong"}"#,
                    ))
                    .status,
                401
            );
        }
        assert_eq!(
            service
                .handle(request(
                    "POST",
                    "/api/v1/auth/login",
                    br#"{"username":"admin","password":"correct horse"}"#,
                ))
                .status,
            429
        );
        service.clock.set(131);
        assert_eq!(
            service
                .handle(request(
                    "POST",
                    "/api/v1/auth/login",
                    br#"{"username":"admin","password":"correct horse"}"#,
                ))
                .status,
            200
        );
    }

    #[test]
    fn generated_admin_credential_is_loadable_and_refuses_overwrite() {
        let random = Random::new();
        assert!(PasswordCredential::create_admin("甲乙丙丁戊".as_bytes(), &random).is_err());
        let password = "甲乙丙丁戊己".as_bytes();
        let credential = PasswordCredential::create_admin(password, &random)
            .expect("credential should be generated");
        assert_eq!(credential.username, "Elysium");
        assert_eq!(credential.iterations, MIN_PASSWORD_ITERATIONS);
        assert_eq!(
            credential.capabilities,
            vec![
                "system.read",
                "system.update.write",
                "containers.write",
                "network.read",
                "network.write"
            ]
        );
        assert!(
            !credential
                .parsed_capabilities()
                .contains(&Capability::PackageWrite)
        );
        assert!(credential.verify("Elysium", password));
        assert!(!credential.verify("Elysium", b"wrong password"));

        let path = std::env::temp_dir().join(format!(
            "elysium-auth-{}-{}.json",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        ));
        credential
            .write_new(&path)
            .expect("credential should be written");
        let loaded = PasswordCredential::load(&path).expect("credential should be loadable");
        assert!(loaded.verify("Elysium", password));
        let mut scoped = loaded.clone();
        scoped.capabilities = vec!["system.read".into(), "package.write".into()];
        scoped
            .validate()
            .expect("explicit package capability should be valid");
        assert!(
            scoped
                .parsed_capabilities()
                .contains(&Capability::PackageWrite)
        );
        assert!(
            !scoped
                .parsed_capabilities()
                .contains(&Capability::NetworkWrite)
        );
        scoped.capabilities = vec!["package.write.all".into()];
        assert!(scoped.validate().unwrap_err().contains("capabilities"));
        assert!(credential.write_new(&path).is_err());
        fs::remove_file(path).expect("test credential should be removed");
    }
}
