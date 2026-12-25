//! Device-managed access to the LAN SSH listener.
use super::*;
use base64::Engine;

const POLICY: &str = "/etc/elysium/access-policy.json";
const DROPBEAR: &str = "/etc/config/dropbear";
const MARKER: &str = "/usr/share/elysium/access-policy-v1";
const KEYS: &str = "/etc/dropbear/authorized_keys";
const INIT: &str = "/etc/init.d/dropbear";
const PASSWORD_SERVER: &str = "/usr/libexec/elysium-ssh/dropbear";
const PAM_POLICY: &str = "/etc/pam.d/elysium-ssh";
const PAM_MODULE: &str = "/usr/libexec/elysium-ssh/lib/pam_elysium.so";
const PAM_CONFIGURATION: &[u8] = b"auth requisite /usr/libexec/elysium-ssh/lib/pam_elysium.so\naccount requisite /usr/libexec/elysium-ssh/lib/pam_elysium.so\n";
const ADMIN: &str = "/etc/elysium/auth/admin.json";

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Debug, Default)]
#[serde(rename_all = "camelCase")]
enum Ssh {
    #[default]
    Disabled,
    KeyOnly,
    WebPassword,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Policy {
    schema_version: u32,
    ssh: Ssh,
}

fn configuration(mode: Ssh) -> Vec<u8> {
    let enabled = if mode == Ssh::Disabled { "0" } else { "1" };
    // An upstream init that ignores the Elysium option must stay key-only.
    let extra = if mode == Ssh::WebPassword {
        "\toption ElysiumAuth 'webPassword'\n"
    } else {
        ""
    };
    format!("config dropbear 'elysium'\n\toption enable '{enabled}'\n\toption Interface 'lan'\n\toption Port '22'\n\toption PasswordAuth 'off'\n\toption RootPasswordAuth 'off'\n\toption RootLogin 'on'\n{extra}").into_bytes()
}

fn valid_keys(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut count = 0;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        count += 1;
        let mut fields = line.split_whitespace();
        if count > 16 || fields.next() != Some("ssh-ed25519") {
            return false;
        }
        let Some(encoded) = fields.next() else {
            return false;
        };
        let Ok(blob) = base64::prelude::BASE64_STANDARD.decode(encoded) else {
            return false;
        };
        if blob.len() != 51
            || blob[..4] != 11u32.to_be_bytes()
            || &blob[4..15] != b"ssh-ed25519"
            || blob[15..19] != 32u32.to_be_bytes()
            || !ed25519_dalek::VerifyingKey::from_bytes(blob[19..].try_into().unwrap())
                .is_ok_and(|key| !key.is_weak())
        {
            return false;
        }
    }
    count > 0
}

fn keys() -> io::Result<Option<Vec<u8>>> {
    let path = Path::new(KEYS);
    match trusted_file(path, 16 * 1024) {
        Ok(bytes) if fs::symlink_metadata(path)?.mode() & 0o077 == 0 => Ok(Some(bytes)),
        Ok(_) => Err(refused("SSH public key file permissions differ")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn managed_config() -> io::Result<Vec<u8>> {
    let config = trusted_file(Path::new(DROPBEAR), 64 * 1024)?;
    if [Ssh::Disabled, Ssh::KeyOnly, Ssh::WebPassword]
        .iter()
        .any(|mode| config == configuration(*mode))
    {
        Ok(config)
    } else {
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "custom Dropbear configuration",
        ))
    }
}

fn policy() -> io::Result<Policy> {
    let policy: Policy = json_file(Path::new(POLICY))?;
    if policy.schema_version != 1 {
        return Err(refused("unsupported system access policy"));
    }
    Ok(policy)
}

fn read_policy() -> io::Result<Policy> {
    let policy = policy()?;
    if policy.ssh == Ssh::KeyOnly {
        if !keys()?.is_some_and(|bytes| valid_keys(&bytes)) {
            return Err(refused(
                "key-only access requires private, valid Ed25519 authorized keys",
            ));
        }
    }
    if policy.ssh == Ssh::WebPassword {
        password_ready()?;
    }
    Ok(policy)
}

fn password_ready() -> io::Result<()> {
    password_runtime(Path::new("/"))?;
    if fs::symlink_metadata(ADMIN)?.mode() & 0o077 != 0 {
        return Err(refused("administrator credentials unavailable"));
    }
    let record =
        crate::auth::PasswordCredential::from_record(&trusted_file(Path::new(ADMIN), 64 * 1024)?)
            .map_err(|_| refused("administrator credentials unavailable"))?;
    if !record
        .capabilities
        .iter()
        .any(|c| c == "system.update.write")
    {
        return Err(refused("administrator credentials unavailable"));
    }
    Ok(())
}

fn password_runtime(root: &Path) -> io::Result<()> {
    for relative in [PASSWORD_SERVER, PAM_MODULE] {
        let path = root.join(relative.trim_start_matches('/'));
        check_parents(&path)?;
        let m = fs::symlink_metadata(path)?;
        if !m.is_file()
            || m.uid() != 0
            || m.mode() & 0o022 != 0
            || m.len() == 0
            || (relative == PASSWORD_SERVER && m.mode() & 0o111 == 0)
        {
            return Err(refused("unavailable SSH authentication component"));
        }
    }
    if trusted_file(&root.join(PAM_POLICY.trim_start_matches('/')), 4096)? != PAM_CONFIGURATION {
        return Err(refused("unmanaged SSH authentication configuration"));
    }
    Ok(())
}

pub(super) fn check_candidate(root: &Path) -> io::Result<()> {
    if policy()?.ssh == Ssh::WebPassword {
        password_runtime(root)?;
    }
    Ok(())
}

pub(super) fn assert_current() -> io::Result<()> {
    let policy = read_policy()?;
    if trusted_file(Path::new(MARKER), 64)? != b"elysium-access-policy-v1\n"
        || trusted_file(Path::new(DROPBEAR), 64 * 1024)? != configuration(policy.ssh)
    {
        return Err(refused(
            "apply the system SSH policy before preparing an update",
        ));
    }
    Ok(())
}

pub fn apply_access_policy() -> io::Result<serde_json::Value> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(refused("system access policy requires local root"));
    }
    if !Path::new("/etc/elysium/ab-layout.json").try_exists()? {
        return Ok(serde_json::json!({"status":"UNAVAILABLE"}));
    }
    let image: serde_json::Value = json_file(Path::new("/etc/elysium/image.json"))?;
    if image["product"] != "Elysium OS" {
        return Err(refused("system access policy requires an Elysium image"));
    }
    let _guard = crate::system_mutation::Exclusive::acquire()?;
    if !Path::new(POLICY).try_exists()? {
        new_file(
            Path::new(POLICY),
            b"{\"schemaVersion\":1,\"ssh\":\"disabled\"}\n",
            0o600,
        )?;
        File::open("/etc/elysium")?.sync_all()?;
    }
    let policy = read_policy()?;
    let expected = configuration(policy.ssh);
    let changed = managed_config()? != expected;
    if changed {
        replace_file(Path::new(DROPBEAR), &expected, 0o600)?;
    }
    Ok(serde_json::json!({"status":"APPLIED","ssh":policy.ssh,"changed":changed}))
}

fn image_ready() -> io::Result<()> {
    let image: serde_json::Value = json_file(Path::new("/etc/elysium/image.json"))?;
    let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
    if image["product"] != "Elysium OS"
        || layout.partition_names().is_err()
        || trusted_file(Path::new(MARKER), 64)? != b"elysium-access-policy-v1\n"
    {
        return Err(refused("installed system access policy unavailable"));
    }
    Ok(())
}

fn config_committed() -> io::Result<()> {
    match fs::symlink_metadata("/tmp/.uci/dropbear") {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(m) if m.is_file() && m.len() == 0 => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "pending Dropbear configuration",
        )),
        Err(e) => Err(e),
    }
}

fn key_count(bytes: &[u8]) -> usize {
    bytes
        .split(|b| *b == b'\n')
        .filter(|line| !line.trim_ascii().is_empty())
        .count()
}

fn enrollment(previous: &[u8], key: Option<&str>) -> io::Result<Vec<u8>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "a valid Ed25519 public key is required",
        )
    };
    if !previous.trim_ascii().is_empty() && !valid_keys(previous) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "existing SSH keys are not managed",
        ));
    }
    let mut updated = previous.to_vec();
    if let Some(key) = key {
        let line = key
            .strip_suffix("\r\n")
            .or_else(|| key.strip_suffix('\n'))
            .unwrap_or(key)
            .trim_matches(' ');
        if line.len() > 1024 || line.chars().any(char::is_control) || !valid_keys(line.as_bytes()) {
            return Err(invalid());
        }
        let identity = line.split_whitespace().nth(1).ok_or_else(invalid)?;
        if !std::str::from_utf8(previous)
            .map_err(|_| invalid())?
            .lines()
            .any(|old| old.split_whitespace().nth(1) == Some(identity))
        {
            if !updated.is_empty() && !updated.ends_with(b"\n") {
                updated.push(b'\n');
            }
            updated.extend_from_slice(line.as_bytes());
            updated.push(b'\n');
        }
    }
    if updated.len() > 16 * 1024 || !valid_keys(&updated) {
        return Err(invalid());
    }
    Ok(updated)
}

fn view(mode: Ssh, active: bool, bytes: &[u8]) -> serde_json::Value {
    serde_json::json!({"schemaVersion":1,"enabled":active,"mode":mode,"keyCount":key_count(bytes)})
}

pub(crate) fn ssh_settings() -> io::Result<serde_json::Value> {
    image_ready()?;
    let _guard = crate::system_mutation::Exclusive::acquire()?;
    config_committed()?;
    let mode = read_policy()?.ssh;
    if managed_config()? != configuration(mode) {
        return Err(refused("SSH policy differs"));
    }
    let matches = running_state(mode)?;
    if mode == Ssh::Disabled && !matches {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "unmanaged active SSH listener",
        ));
    }
    Ok(view(
        mode,
        mode != Ssh::Disabled && matches,
        &keys()?.unwrap_or_default(),
    ))
}

fn run(program: &str, args: &[&str], seconds: u64) -> io::Result<Vec<u8>> {
    let mut command = std::process::Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    let output = crate::package_command::capture(
        &mut command,
        32768,
        std::time::Duration::from_secs(seconds),
        false,
    )
    .map_err(io::Error::other)?;
    if !output.status.success() {
        return Err(refused("SSH service command failed"));
    }
    Ok(output.stdout)
}

fn running_state(mode: Ssh) -> io::Result<bool> {
    let services: serde_json::Value = serde_json::from_slice(&run(
        "/bin/ubus",
        &[
            "-t",
            "2",
            "call",
            "service",
            "list",
            r#"{"name":"dropbear","verbose":true}"#,
        ],
        4,
    )?)?;
    let mut instances = services["dropbear"]["instances"]
        .as_object()
        .into_iter()
        .flat_map(|instances| instances.values())
        .filter(|instance| instance["running"] == true);
    let Some(instance) = instances.next() else {
        return Ok(mode == Ssh::Disabled);
    };
    if mode == Ssh::Disabled || instances.next().is_some() {
        return Ok(false);
    }
    let Some(command) = instance["command"].as_array() else {
        return Ok(false);
    };
    let interface: serde_json::Value = serde_json::from_slice(&run(
        "/bin/ubus",
        &["-t", "2", "call", "network.interface.lan", "status"],
        4,
    )?)?;
    let Some(lan_device) = interface["l3_device"]
        .as_str()
        .filter(|name| !name.is_empty())
    else {
        return Ok(false);
    };
    Ok(listener_matches(mode, command, lan_device))
}

fn listener_matches(mode: Ssh, command: &[serde_json::Value], lan_device: &str) -> bool {
    let flag = |name: &str| command.iter().any(|part| part == name);
    let server = if mode == Ssh::WebPassword {
        PASSWORD_SERVER
    } else {
        "/usr/sbin/dropbear"
    };
    command.first().is_some_and(|v| v == server)
        && !flag("-B")
        && flag("-s") == (mode == Ssh::KeyOnly)
        && flag("-g") == (mode == Ssh::KeyOnly)
        && command
            .windows(2)
            .any(|v| v[0] == "-l" && v[1] == lan_device)
        && command.windows(2).any(|v| v[0] == "-p" && v[1] == "22")
}

fn service(mode: Ssh) -> io::Result<()> {
    if mode != Ssh::Disabled {
        run(INIT, &["enable"], 5)?;
        run(INIT, &["start"], 40)?;
    } else {
        // An instance waiting for a LAN event must lose its procd triggers too.
        // Stopping an already absent service can legitimately return "not found".
        let disabled = run(INIT, &["disable"], 5);
        if let Err(error) = run(INIT, &["stop"], 10) {
            if !running_state(Ssh::Disabled)? {
                return Err(error);
            }
        }
        disabled?;
    }
    for _ in 0..20 {
        if running_state(mode)? {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err(refused("SSH listener did not reach the requested state"))
}

pub(super) fn settings_guard() -> io::Result<crate::system_mutation::Exclusive> {
    image_ready()?;
    let guard = crate::system_mutation::Exclusive::acquire()?;
    require_idle_system()?;
    Ok(guard)
}

pub(super) fn app_install_guard() -> io::Result<crate::system_mutation::AppInstall> {
    image_ready()?;
    let guard = crate::system_mutation::AppInstall::acquire()?;
    require_idle_system()?;
    Ok(guard)
}

fn require_idle_system() -> io::Result<()> {
    for name in ["prepared.json", "pending.json"] {
        let record = Path::new(STATE).join(name);
        if record.try_exists()? && json_file::<PreparedUpdate>(&record)?.phase != "confirmed" {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "finish the pending update first",
            ));
        }
    }
    if Path::new(storage_maintenance::ARMED_LOCK).try_exists()? {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "maintenance has been scheduled",
        ));
    }
    Ok(())
}

pub(crate) fn update_ssh(
    enabled: bool,
    web_password: bool,
    key: Option<&str>,
) -> io::Result<serde_json::Value> {
    let guard = settings_guard()?;
    config_committed()?;
    let original_config = managed_config()?;
    let old = policy()?.ssh;
    let desired = match (enabled, web_password) {
        (false, _) => Ssh::Disabled,
        (true, true) => Ssh::WebPassword,
        (true, false) => Ssh::KeyOnly,
    };
    if desired == Ssh::WebPassword {
        password_ready()?;
    }
    let existing = keys()?;
    let previous = existing.as_deref().unwrap_or_default();
    let updated = if desired == Ssh::KeyOnly {
        enrollment(previous, key)?
    } else {
        previous.to_owned()
    };
    if enabled {
        let init = trusted_file(Path::new(INIT), 32 * 1024)?;
        if !init
            .windows(b"\t\tDirectInterface=lan\n".len())
            .any(|w| w == b"\t\tDirectInterface=lan\n")
        {
            return Err(refused("LAN-bound SSH service is not installed"));
        }
        if desired == Ssh::WebPassword
            && !init
                .windows(PASSWORD_SERVER.len())
                .any(|v| v == PASSWORD_SERVER.as_bytes())
        {
            return Err(refused("the SSH authentication service is unavailable"));
        }
    }
    let write_policy = |mode| {
        replace_file(
            Path::new(POLICY),
            &serde_json::to_vec(&Policy {
                schema_version: 1,
                ssh: mode,
            })?,
            0o600,
        )
    };
    guard.validate()?;
    let expected = configuration(desired);
    // The stored policy is the boot-time source of truth. Enable it only after
    // the authenticated LAN listener is confirmed. Disable it before stopping.
    let apply = || -> io::Result<()> {
        if !enabled && old != desired {
            write_policy(desired)?;
        }
        if updated != previous {
            ensure_directory(Path::new("/etc/dropbear"))?;
            replace_file(Path::new(KEYS), &updated, 0o600)?;
        }
        if original_config != expected {
            replace_file(Path::new(DROPBEAR), &expected, 0o600)?;
        }
        if old != desired && old != Ssh::Disabled && desired != Ssh::Disabled {
            service(Ssh::Disabled)?;
        }
        service(desired)?;
        if enabled && old != desired {
            write_policy(desired)?;
        }
        Ok(())
    };
    if let Err(error) = apply() {
        // Stop any newly launched listener even when persistence failed (e.g.
        // insufficient space for the final policy rename). Restore service
        // only once its original authorization files have been restored.
        let stopped = service(Ssh::Disabled);
        if enabled {
            // Restore the old enrolled keys, policy and service on an activation
            // failure. A disabled request always keeps the fail-closed policy.
            if policy()?.ssh != old {
                write_policy(old)?;
            }
            if updated != previous {
                match existing {
                    Some(bytes) => replace_file(Path::new(KEYS), &bytes, 0o600)?,
                    None if Path::new(KEYS).try_exists()? => {
                        fs::remove_file(KEYS)?;
                        File::open("/etc/dropbear")?.sync_all()?;
                    }
                    None => (),
                }
            }
            replace_file(Path::new(DROPBEAR), &configuration(old), 0o600)?;
            if old != Ssh::Disabled {
                service(old)?;
            }
        }
        stopped?;
        return Err(error);
    }
    Ok(view(desired, desired != Ssh::Disabled, &updated))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicit_web_password_policy_selects_the_dedicated_server() {
        assert_eq!(serde_json::to_value(Ssh::default()).unwrap(), "disabled");
        assert_eq!(
            serde_json::from_str::<Policy>(r#"{"schemaVersion":1,"ssh":"webPassword"}"#)
                .unwrap()
                .ssh,
            Ssh::WebPassword
        );
        let old = configuration(Ssh::KeyOnly);
        let web = configuration(Ssh::WebPassword);
        assert_eq!(&web[..old.len()], old);
        assert_eq!(&web[old.len()..], b"\toption ElysiumAuth 'webPassword'\n");
        let command = |parts: &[&str]| {
            parts
                .iter()
                .map(|part| serde_json::Value::from(*part))
                .collect::<Vec<_>>()
        };
        let pass = command(&[PASSWORD_SERVER, "-F", "-l", "br-lan", "-p", "22"]);
        let keys = command(&[
            "/usr/sbin/dropbear",
            "-F",
            "-l",
            "br-lan",
            "-p",
            "22",
            "-g",
            "-s",
        ]);
        assert!(listener_matches(Ssh::WebPassword, &pass, "br-lan"));
        assert!(listener_matches(Ssh::KeyOnly, &keys, "br-lan"));
        assert!(!listener_matches(Ssh::WebPassword, &keys, "br-lan"));
        assert!(!listener_matches(Ssh::WebPassword, &pass, "eth-wan"));
        assert!(!listener_matches(Ssh::KeyOnly, &pass, "br-lan"));
        assert_eq!(view(Ssh::WebPassword, false, b"")["mode"], "webPassword");
        assert_eq!(view(Ssh::WebPassword, false, b"")["enabled"], false);
        assert!(serde_json::from_str::<Policy>(r#"{"schemaVersion":1,"ssh":"password"}"#).is_err());
        assert!(
            serde_json::from_str::<Policy>(
                r#"{"schemaVersion":1,"ssh":"disabled","command":"other"}"#
            )
            .is_err()
        );
    }
    #[test]
    fn authorized_keys_must_be_plain_valid_ed25519_records() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32])
            .verifying_key()
            .to_bytes();
        let mut blob = 11u32.to_be_bytes().to_vec();
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend_from_slice(&key);
        let encoded = base64::prelude::BASE64_STANDARD.encode(&blob);
        let line = format!("ssh-ed25519 {encoded} owner\n");
        assert!(valid_keys(line.as_bytes()));
        assert!(!valid_keys(format!("command=other {line}").as_bytes()));
        assert!(!valid_keys(b"ssh-ed25519 invalid\n"));
        assert!(!valid_keys(b"ssh-rsa invalid\n"));
        assert!(!valid_keys(b"\n"));
        assert!(!valid_keys(line.repeat(17).as_bytes()));
        assert!(enrollment(b"", None).is_err());
        assert!(enrollment(b"", Some(&line.repeat(2))).is_err());
        assert!(enrollment(b"", Some(&line.replace("owner", "owner\0"))).is_err());
        assert!(enrollment(b"", Some("-----BEGIN OPENSSH PRIVATE KEY-----")).is_err());
        assert_eq!(enrollment(b"", Some(&line)).unwrap(), line.as_bytes());
        assert_eq!(
            enrollment(line.as_bytes(), Some(&line.replace("owner", "renamed"))).unwrap(),
            line.as_bytes()
        );
        assert_eq!(enrollment(line.as_bytes(), None).unwrap(), line.as_bytes());
        assert!(enrollment(b"ssh-rsa existing\n", Some(&line)).is_err());
        let other = ed25519_dalek::SigningKey::from_bytes(&[11; 32])
            .verifying_key()
            .to_bytes();
        blob[19..].copy_from_slice(&other);
        let added = format!(
            "ssh-ed25519 {} added",
            base64::prelude::BASE64_STANDARD.encode(&blob)
        );
        assert_eq!(
            enrollment(line.trim_end().as_bytes(), Some(&added)).unwrap(),
            format!("{line}{added}\n").into_bytes()
        );
        assert!(enrollment(line.repeat(16).as_bytes(), Some(&added)).is_err());
    }
}
