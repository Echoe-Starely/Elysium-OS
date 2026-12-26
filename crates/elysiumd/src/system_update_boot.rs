//! Split active/trial GRUB environment and candidate health confirmation.
use super::*;
use std::{
    net::{TcpStream, UdpSocket},
    process::Command,
    time::{Duration, Instant},
};

const ENV_HEADER: &[u8] = b"# GRUB Environment Block\n";
fn env_bytes(key: &str, value: &str) -> Vec<u8> {
    let mut bytes = ENV_HEADER.to_vec();
    bytes.extend_from_slice(format!("{key}={value}\n").as_bytes());
    bytes.resize(1024, b'#');
    bytes
}
fn env_value(bytes: &[u8], key: &str) -> io::Result<String> {
    if bytes.len() != 1024 || !bytes.starts_with(ENV_HEADER) {
        return Err(refused("invalid boot environment length or header"));
    }
    let text = std::str::from_utf8(&bytes[ENV_HEADER.len()..]).map_err(io::Error::other)?;
    // grub-editenv includes warning comments and deletes empty variables.
    let mut records = text
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let Some(record) = records.next() else {
        return if key == "trial_slot" {
            Ok(String::new())
        } else {
            Err(refused("missing confirmed boot slot"))
        };
    };
    if records.next().is_some() {
        return Err(refused("duplicate or unexpected boot environment fields"));
    }
    let value = record
        .strip_prefix(&format!("{key}="))
        .ok_or_else(|| refused("invalid boot environment field"))?;
    if !["", "A", "B"].contains(&value) {
        return Err(refused("unsupported boot environment slot"));
    }
    Ok(value.into())
}
pub(super) fn read_env(efi: &Mount, name: &str, key: &str) -> io::Result<String> {
    env_value(
        &trusted_file(&efi.path.join(format!("boot/grub/{name}.env")), 1024)?,
        key,
    )
}
fn write_env(efi: &Mount, name: &str, key: &str, value: &str) -> io::Result<()> {
    let path = efi.path.join(format!("boot/grub/{name}.env"));
    let _ = read_env(efi, name, key)?;
    let mut f = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)?;
    f.write_all(&env_bytes(key, value))?;
    f.sync_all()?;
    efi.sync()?;
    if read_env(efi, name, key)? != value {
        return Err(refused("boot environment readback differs"));
    }
    Ok(())
}
fn capture(program: &str, args: &[&str]) -> io::Result<Vec<u8>> {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    let out =
        crate::package_command::capture(&mut command, 64 * 1024, Duration::from_secs(2), false)
            .map_err(io::Error::other)?;
    if !out.status.success() {
        return Err(refused("local health command failed"));
    }
    Ok(out.stdout)
}
pub(super) fn wan_ready() -> io::Result<bool> {
    let value: serde_json::Value = serde_json::from_slice(&capture(
        "/bin/ubus",
        &["-t", "1", "call", "network.interface.wan", "status"],
    )?)?;
    Ok(value["up"] == true
        && value["ipv4-address"]
            .as_array()
            .is_some_and(|v| !v.is_empty()))
}
fn kernel_digest(path: &Path, bytes: u64) -> io::Result<String> {
    check_parents(path)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    if !file.metadata()?.is_file() || file.metadata()?.len() != bytes {
        return Err(refused("candidate kernel length differs"));
    }
    let mut hash = Sha256::new();
    let mut buffer = [0; 128 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(format!("{:x}", hash.finalize()))
}
pub(super) fn check_kernel(path: &Path, bytes: u64, expected: &str) -> io::Result<()> {
    if kernel_digest(path, bytes)? != expected {
        return Err(refused("candidate kernel readback differs"));
    }
    Ok(())
}
pub(super) fn assert_unarmed(path: &Path, active: &str) -> io::Result<()> {
    let efi = Mount::new(path, "vfat", "efi")?;
    if read_env(&efi, "active", "active_slot")? != active
        || !read_env(&efi, "trial", "trial_slot")?.is_empty()
    {
        return Err(refused(
            "finish the existing trial before preparing another update",
        ));
    }
    efi.close()
}
fn selected_source_hashes<'a>(
    record: &'a PreparedUpdate,
    recovery_point: Option<&str>,
) -> io::Result<&'a BTreeMap<String, String>> {
    match (&record.configuration_restore, recovery_point) {
        (Some(restore), Some(point)) if restore.recovery_point_id == point => {
            restore.validate()?;
            let (metadata, _) = configuration_backup::read_recovery_point(point)?;
            if metadata.configuration_sha256 != restore.recovery_point_sha256 {
                return Err(refused(
                    "the selected recovery point changed after preparation",
                ));
            }
            Ok(&restore.source_configuration_sha256)
        }
        (None, None) => Ok(&record.configuration_sha256),
        _ => Err(refused(
            "scheduled operation does not match the selected recovery point",
        )),
    }
}

pub fn arm() -> io::Result<PreparedUpdate> {
    arm_inner(None, None)
}

pub(crate) fn arm_matching(
    manifest: &str,
    recovery_point: Option<&str>,
) -> io::Result<PreparedUpdate> {
    arm_inner(Some(manifest), recovery_point)
}

pub fn arm_configuration_restore(point: &str) -> io::Result<PreparedUpdate> {
    arm_inner(None, Some(point))
}

fn arm_inner(
    expected_manifest: Option<&str>,
    recovery_point: Option<&str>,
) -> io::Result<PreparedUpdate> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(refused("boot selection requires local root authority"));
    }
    let lock = Lock::acquire()?;
    assert_network_quiescent()?;
    let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
    let active = slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?, &layout)?;
    let mut prepared: PreparedUpdate = json_file(&Path::new(STATE).join("prepared.json"))?;
    let policy: InstalledPolicy = json_file(&Path::new(STATE).join("policy.json"))?;
    let source_hashes = selected_source_hashes(&prepared, recovery_point)?;
    let single = active == "system";
    if prepared.schema_version != 1
        || prepared.phase != "prepared"
        || prepared.active_slot != active
        || !valid_candidate(&active,&prepared.candidate_slot)
        || !policy.development
        || policy.schema_version != 1
        || prepared.release_counter <= policy.release_counter
        || expected_manifest.is_some_and(|digest| digest != prepared.manifest_sha256)
        || configuration_hashes(&capture_configuration()?) != *source_hashes
    {
        return Err(refused("prepared update or current configuration changed"));
    }
    if single { single::schedule(&lock,&mut prepared,&policy)?; return Ok(prepared); }
    let dev = devices(&layout, &active)?;
    drop(dev.inactive);
    let candidate = Mount::new(&dev.inactive_path, "ext4", "root")?;
    let pending: PreparedUpdate =
        json_file(&candidate.path.join("etc/elysium/update/pending.json"))?;
    if serde_json::to_vec(&pending)? != serde_json::to_vec(&prepared)? {
        return Err(refused("candidate pending state differs"));
    }
    for (relative, expected) in &prepared.configuration_sha256 {
        if bundle::hex_sha256(&trusted_file(&candidate.path.join(relative), 256 * 1024)?)
            != *expected
        {
            return Err(refused("candidate configuration differs"));
        }
    }
    candidate.close()?;
    let efi = Mount::new(&dev.efi_path, "vfat", "efi")?;
    if read_env(&efi, "active", "active_slot")? != active
        || !read_env(&efi, "trial", "trial_slot")?.is_empty()
        || kernel_digest(
            &efi.path
                .join(format!("boot/vmlinuz-{}", prepared.candidate_slot)),
            prepared.kernel_bytes,
        )? != prepared.kernel_sha256
    {
        return Err(refused(
            "confirmed boot selection or candidate kernel differs",
        ));
    }
    // Only this independent one-shot file is changed; active.env remains intact.
    lock.validate()?;
    write_env(&efi, "trial", "trial_slot", &prepared.candidate_slot)?;
    efi.close()?;
    prepared.phase = "armed".into();
    prepared.boot_selection_changed = true;
    replace_file(
        &Path::new(STATE).join("prepared.json"),
        &serde_json::to_vec(&prepared)?,
        0o600,
    )?;
    Ok(prepared)
}
pub fn cancel() -> io::Result<serde_json::Value> {
    cancel_inner(None, None)
}

pub(crate) fn cancel_matching(
    manifest: &str,
    recovery_point: Option<&str>,
) -> io::Result<serde_json::Value> {
    cancel_inner(Some(manifest), recovery_point)
}

fn cancel_inner(
    expected_manifest: Option<&str>,
    recovery_point: Option<&str>,
) -> io::Result<serde_json::Value> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(refused("update cancellation requires local root authority"));
    }
    let lock = Lock::acquire()?;
    let path = Path::new(STATE).join("prepared.json");
    if !path.try_exists()? {
        if expected_manifest.is_some() {
            return Err(refused("the selected update is not pending"));
        }
        return Ok(serde_json::json!({"status":"NOT_PENDING"}));
    }
    let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
    let active = slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?, &layout)?;
    let record: PreparedUpdate = json_file(&path)?;
    if record.schema_version != 1
        || record.active_slot != active
        || !valid_candidate(&active,&record.candidate_slot)
        || !["preparing", "prepared", "armed"].contains(&record.phase.as_str())
        || (expected_manifest.is_some()
            && record
                .configuration_restore
                .as_ref()
                .map(|restore| restore.recovery_point_id.as_str())
                != recovery_point)
        || expected_manifest.is_some_and(|digest| digest != record.manifest_sha256)
    {
        return Err(refused(
            "only the source system may cancel its pending update",
        ));
    }
    if active=="system" {
        lock.validate()?;
        single::boot_state(&layout,&record,true)?;
        single::clear_candidate()?;
        fs::remove_file(path)?;
        File::open(STATE)?.sync_all()?;
        return Ok(serde_json::json!({"status":"CANCELLED","bootSelectionChanged":record.phase=="armed"}));
    }
    let dev = devices(&layout, &active)?;
    drop(dev.inactive);
    let efi = Mount::new(&dev.efi_path, "vfat", "efi")?;
    let trial = read_env(&efi, "trial", "trial_slot")?;
    if read_env(&efi, "active", "active_slot")? != active
        || (!trial.is_empty() && trial != record.candidate_slot)
    {
        return Err(refused(
            "confirmed boot selection differs during cancellation",
        ));
    }
    lock.validate()?;
    if !trial.is_empty() {
        write_env(&efi, "trial", "trial_slot", "")?;
    }
    efi.close()?;
    fs::remove_file(&path)?;
    File::open(STATE)?.sync_all()?;
    Ok(serde_json::json!({"status":"CANCELLED","bootSelectionChanged":!trial.is_empty()}))
}

pub(crate) fn reboot_matching(
    expected_manifest: &str,
    recovery_point: Option<&str>,
) -> io::Result<()> {
    let lock = Lock::acquire()?;
    assert_network_quiescent()?;
    let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
    let active = slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?, &layout)?;
    let record: PreparedUpdate = json_file(&Path::new(STATE).join("prepared.json"))?;
    let source_hashes = selected_source_hashes(&record, recovery_point)?;
    if record.schema_version != 1
        || record.phase != "armed"
        || record.manifest_sha256 != expected_manifest
        || record.active_slot != active
        || !valid_candidate(&active,&record.candidate_slot)
        || configuration_hashes(&capture_configuration()?) != *source_hashes
    {
        return Err(refused(
            "the selected update is not scheduled or configuration changed",
        ));
    }
    if active=="system" {
        single::boot_state(&layout,&record,false)?;
        lock.validate()?;
        return dispatch_restart();
    }
    let dev = devices(&layout, &active)?;
    drop(dev.inactive);
    let efi = Mount::new(&dev.efi_path, "vfat", "efi")?;
    if read_env(&efi, "active", "active_slot")? != active
        || read_env(&efi, "trial", "trial_slot")? != record.candidate_slot
    {
        return Err(refused("the selected trial is no longer scheduled"));
    }
    efi.close()?;
    lock.validate()?;
    dispatch_restart()
}
pub(super) fn dispatch_restart() -> io::Result<()> {
    capture("/sbin/reboot", &[]).map(|_| ())
}
pub(super) fn api_ready(lan: std::net::Ipv4Addr, allow_setup: bool) -> io::Result<()> {
    let address = std::net::SocketAddr::from((lan, 80));
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(300))?;
    stream.set_read_timeout(Some(Duration::from_millis(500)))?;
    stream.set_write_timeout(Some(Duration::from_millis(500)))?;
    write!(
        stream,
        "GET /api/v1/auth/setup HTTP/1.1\r\nHost: {lan}\r\nConnection: close\r\n\r\n"
    )?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut stream)
        .take(16385)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 16384 || !bytes.starts_with(b"HTTP/1.1 200 ") {
        return Err(refused("management API not ready"));
    }
    let boundary = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| refused("management response has no body"))?;
    let body: serde_json::Value = serde_json::from_slice(&bytes[boundary + 4..])?;
    if !body["setupRequired"]
        .as_bool()
        .is_some_and(|required| allow_setup || !required)
    {
        return Err(refused("candidate did not restore login configuration"));
    }
    Ok(())
}
fn dns_ready(lan: std::net::Ipv4Addr) -> io::Result<()> {
    // Query localhost through the actual LAN DNS listener, no Internet dependency.
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect((lan, 53))?;
    socket.set_read_timeout(Some(Duration::from_millis(400)))?;
    let query =
        b"\x45\x59\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09localhost\x00\x00\x01\x00\x01";
    socket.send(query)?;
    let mut reply = [0; 2048];
    let n = socket.recv(&mut reply)?;
    if n < 12
        || reply[..2] != query[..2]
        || reply[2] & 0x80 == 0
        || reply[3] & 0x0f != 0
        || reply[6..8] == [0, 0]
    {
        return Err(refused("LAN DNS not ready"));
    }
    Ok(())
}
pub(super) fn lan_services_ready() -> io::Result<std::net::Ipv4Addr> {
    let rules: serde_json::Value = serde_json::from_slice(&capture(
        "/usr/sbin/nft",
        &["-j", "list", "chain", "inet", "fw4", "forward"],
    )?)?;
    if !rules["nftables"].as_array().is_some_and(|v| {
        v.iter()
            .any(|r| r["chain"]["name"] == "forward" && r["chain"]["table"] == "fw4")
    }) {
        return Err(refused("forward firewall is not loaded"));
    }
    let service: serde_json::Value = serde_json::from_slice(&capture(
        "/bin/ubus",
        &[
            "-t",
            "1",
            "call",
            "service",
            "list",
            r#"{"name":"dnsmasq"}"#,
        ],
    )?)?;
    if !service["dnsmasq"]["instances"]
        .as_object()
        .is_some_and(|v| v.values().any(|i| i["running"] == true))
    {
        return Err(refused("DHCP/DNS service is not running"));
    }
    let lan = crate::management_lan::address()?;
    dns_ready(lan)?;
    Ok(lan)
}
fn network_ready(wan_required: bool) -> io::Result<()> {
    if wan_required && !wan_ready()? {
        return Err(refused("previously active WAN is not restored"));
    }
    api_ready(lan_services_ready()?, false)?;
    container_runtime::boot_ready()
}
fn confirm(pending: &mut PreparedUpdate) -> io::Result<()> {
    let lock = Lock::acquire()?;
    if let Some(restore) = &pending.configuration_restore {
        restore.validate()?;
        if trusted_file(Path::new("/usr/share/elysium/configuration-restore-v1"), 64)?
            != b"elysium-configuration-restore-v1\n"
        {
            return Err(refused(
                "running system does not support configuration restore",
            ));
        }
    }
    let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
    let active = slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?, &layout)?;
    let policy: InstalledPolicy = json_file(&Path::new(STATE).join("policy.json"))?;
    let image: serde_json::Value = json_file(Path::new("/etc/elysium/image.json"))?;
    if active != pending.candidate_slot
        || pending.phase != "prepared"
        || policy.release_counter != pending.release_counter
        || image["package"]["version"] != pending.version
        || configuration_hashes(&capture_configuration()?) != pending.configuration_sha256
    {
        return Err(refused(
            "candidate identity or migrated configuration differs",
        ));
    }
    if active=="system" {
        if pending.release_counter >= 1282 {
            data::open_root()?;
            app_platform::bootstrap::check(pending.release_counter)?;
            app_install::store::proof(Path::new("/"), Path::new(data::DATA_ROOT), pending.release_counter)?;
        }
        single::verify_kernel(&layout,pending)?;
        network_ready(pending.wan_required)?;
        lock.validate()?;
        single::clear_candidate()?;
        pending.phase="confirmed".into();
        pending.boot_selection_changed=true;
        return replace_file(&Path::new(STATE).join("pending.json"),&serde_json::to_vec(pending)?,0o600);
    }
    let dev = devices(&layout, &active)?;
    drop(dev.inactive);
    let efi = Mount::new(&dev.efi_path, "vfat", "efi")?;
    let confirmed_slot = read_env(&efi, "active", "active_slot")?;
    if (confirmed_slot != pending.active_slot && confirmed_slot != active)
        || !read_env(&efi, "trial", "trial_slot")?.is_empty()
    {
        return Err(refused(
            "trial was not consumed or active selection differs",
        ));
    }
    if kernel_digest(
        &efi.path.join(format!("boot/vmlinuz-{active}")),
        pending.kernel_bytes,
    )? != pending.kernel_sha256
    {
        return Err(refused("running candidate kernel differs"));
    }
    network_ready(pending.wan_required)?;
    lock.validate()?;
    // Confirmation is the only operation allowed to change active.env.
    if confirmed_slot != active {
        write_env(&efi, "active", "active_slot", &active)?;
    }
    efi.close()?;
    pending.phase = "confirmed".into();
    pending.boot_selection_changed = true;
    replace_file(
        &Path::new(STATE).join("pending.json"),
        &serde_json::to_vec(pending)?,
        0o600,
    )?;
    Ok(())
}
// The confirmation must be durable before removing the retry source. A busy
// or unavailable Data volume must not turn a successful boot into a rollback.
fn cleanup_confirmed(pending: &PreparedUpdate) {
    if spool::remove_confirmed(pending).is_err() {
        eprintln!("system update: deferred package cleanup until next boot");
    }
}

pub fn health() -> io::Result<serde_json::Value> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(refused(
            "boot health confirmation requires local root authority",
        ));
    }
    let path = Path::new(STATE).join("pending.json");
    if !path.try_exists()? {
        return Ok(serde_json::json!({"status":"NOT_PENDING"}));
    }
    let mut pending: PreparedUpdate = json_file(&path)?;
    if pending.phase == "confirmed" {
        cleanup_confirmed(&pending);
        return Ok(serde_json::json!({"status":"ALREADY_CONFIRMED"}));
    }
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        match confirm(&mut pending) {
            Ok(()) => {
                cleanup_confirmed(&pending);
                return Ok(serde_json::json!({"status":"CONFIRMED","update":pending}));
            }
            Err(error) if Instant::now() >= end => {
                // Graceful shutdown lets netifd terminate PPP before the old slot boots.
                if pending.candidate_slot != "system" { let _ = capture("/sbin/reboot", &[]); }
                return Err(error);
            }
            Err(_) => std::thread::sleep(Duration::from_millis(500)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn split_environment_accepts_only_exact_single_slot_records() {
        for value in ["", "A", "B"] {
            assert_eq!(
                env_value(&env_bytes("trial_slot", value), "trial_slot").unwrap(),
                value
            );
        }
        assert!(env_value(&env_bytes("active_slot", "A"), "trial_slot").is_err());
        assert!(env_value(&env_bytes("trial_slot", "C"), "trial_slot").is_err());
        assert!(env_value(&env_bytes("trial_slot", "A\nactive_slot=B"), "trial_slot").is_err());
        let mut torn = env_bytes("trial_slot", "B");
        torn[0] = 0;
        assert!(env_value(&torn, "trial_slot").is_err());
        assert!(env_value(&env_bytes("trial_slot", "B")[..1023], "trial_slot").is_err());
    }
    #[test]
    fn actual_grub_tool_comments_and_deleted_empty_trial_are_supported() {
        let mut active=b"# GRUB Environment Block\n# WARNING: Do not edit this file by tools other than grub-editenv!!!\nactive_slot=A\n".to_vec();
        active.resize(1024, b'#');
        assert_eq!(env_value(&active, "active_slot").unwrap(), "A");
        let mut empty = ENV_HEADER.to_vec();
        empty.extend_from_slice(
            b"# WARNING: Do not edit this file by tools other than grub-editenv!!!\n",
        );
        empty.resize(1024, b'#');
        assert_eq!(env_value(&empty, "trial_slot").unwrap(), "");
        assert!(env_value(&empty, "active_slot").is_err());
        let mut duplicate = ENV_HEADER.to_vec();
        duplicate.extend_from_slice(b"trial_slot=A\ntrial_slot=B\n");
        duplicate.resize(1024, b'#');
        assert!(env_value(&duplicate, "trial_slot").is_err());
    }
}
