//! Signed, independent application generations. The published file and the
//! installed copy have the same wire format. Paths never come from the kit.
use super::*;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Value, json};
use std::{
    os::unix::net::UnixStream,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};

#[path = "app_process.rs"]
mod process;
#[path = "app_icon.rs"]
mod icon;
pub(crate) const LIMIT: usize = 72 * 1024 * 1024;
const ROOT: &str = "app-platform";
const MAGIC: &[u8] = b"ELYKIT1\n";
const BAD: &str = "invalid_application_package";
const IO: &str = "application_storage_unavailable";
const BUSY: &str = "system_mutation_busy";
type Result<T> = std::result::Result<T, &'static str>;
fn storage<T>(_: T) -> &'static str {
    IO
}
fn native(id: &str) -> bool {
    matches!(id, "world" | "chat")
}
fn valid(id: &str) -> bool {
    (2..=40).contains(&id.len())
        && id.as_bytes()[0].is_ascii_lowercase()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.ends_with('-')
}
#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Manifest {
    id: String,
    name: String,
    repository: String,
    version: String,
    counter: u64,
    api: u32,
    min_os: u64,
    ui: usize,
    service: usize,
    legacy: usize,
    sha256: String,
    permissions: Vec<String>,
}
struct Kit {
    meta: Manifest,
    bytes: Vec<u8>,
    offset: usize,
    hash: String,
}
impl Kit {
    fn decode(bytes: Vec<u8>, os: u64) -> Result<Self> {
        if bytes.len() < 77 || bytes.len() > LIMIT || &bytes[..8] != MAGIC {
            return Err(BAD);
        }
        let size = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let offset = 76 + size;
        if size > 4096 || offset >= bytes.len() || bytes[76] != b'{' {
            return Err(BAD);
        }
        let public: [u8; 32] = trusted_file(&Path::new(STATE).join("public-key.bin"), 32)
            .map_err(storage)?
            .try_into()
            .map_err(storage)?;
        Self::verified(bytes, os, &public, offset)
    }
    fn verified(bytes: Vec<u8>, os: u64, public: &[u8; 32], offset: usize) -> Result<Self> {
        let message = [MAGIC, &bytes[76..offset]].concat();
        let signature = Signature::from_slice(&bytes[12..76]).map_err(|_| BAD)?;
        VerifyingKey::from_bytes(public)
            .map_err(|_| BAD)?
            .verify_strict(&message, &signature)
            .map_err(|_| "invalid_signature")?;
        let m: Manifest = serde_json::from_slice(&bytes[76..offset]).map_err(|_| BAD)?;
        if !valid(&m.id)
            || m.name.trim().is_empty()
            || m.name.len() > 100
            || m.name.chars().any(char::is_control)
            || m.counter == 0
            || m.counter > 9_007_199_254_740_991
            || app_release::version(&m.version).is_err()
            || app_release::repository(&m.repository).as_deref() != Some(&m.repository)
            || m.min_os < 1283
            || m.api != 1
            || os < m.min_os
        {
            return Err("incompatible_application");
        }
        let platform = native(&m.id);
        if platform {
            if m.repository != format!("echoe-starely/elysium-{}", m.id)
                || m.permissions != ["native"]
            {
                return Err(BAD);
            }
        } else if m.legacy != 0 || m.permissions != ["private-state"] {
            return Err("permission_denied");
        }
        if !(1..=6 * 1024 * 1024).contains(&m.ui)
            || !(1..=24 * 1024 * 1024).contains(&m.service)
            || m.legacy > 64 * 1024 * 1024
            || m.ui + m.service + m.legacy != bytes.len() - offset
            || bundle::hex_sha256(&bytes[offset..]) != m.sha256
            || std::str::from_utf8(&bytes[offset..offset + m.ui]).is_err()
            || !app_install::world_elf(&bytes[offset + m.ui..offset + m.ui + m.service])
        {
            return Err(BAD);
        }
        let hash = bundle::hex_sha256(&bytes);
        Ok(Self {
            meta: m,
            bytes,
            offset,
            hash,
        })
    }
    fn view(&self) -> &[u8] {
        &self.bytes[self.offset..self.offset + self.meta.ui]
    }
    fn executable(&self) -> &[u8] {
        &self.bytes[self.offset + self.meta.ui..self.offset + self.meta.ui + self.meta.service]
    }
    fn description(&self) -> Value {
        let m = &self.meta;
        let mut result = json!({"id":m.id,"name":m.name,"version":m.version,"repository":m.repository,"permissions":m.permissions,"counter":m.counter,"sha256":self.hash,"native":native(&m.id)});
        if icon::pair(self.view(), native(&m.id)).is_some() {
            result["icons"] = json!(["light", "dark"]);
        }
        result
    }
    fn save(&self, dir: &Path) -> Result<()> {
        let file = dir.join(&self.hash);
        if !file.try_exists().map_err(storage)? {
            replace_file(&file, &self.bytes, 0o600).map_err(storage)?;
        }
        if trusted_file(&file, LIMIT as u64).map_err(storage)? != self.bytes {
            return Err(IO);
        }
        Ok(())
    }
}
fn root() -> PathBuf {
    Path::new(data::DATA_ROOT).join(ROOT)
}
fn app_dir(id: &str) -> Result<PathBuf> {
    if !valid(id) {
        return Err(BAD);
    }
    let volume = data::open_root().map_err(storage)?;
    let apps = application_data::private_child(&volume, ROOT).map_err(storage)?;
    application_data::private_child(&apps, id).map_err(storage)?;
    Ok(root().join(id))
}
fn os() -> Result<u64> {
    let p: InstalledPolicy = json_file(&Path::new(STATE).join("policy.json")).map_err(storage)?;
    Ok(p.release_counter)
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    hash: String,
    enabled: bool,
    uid: u32,
}
impl Selection {
    fn save(&self, dir: &Path) -> Result<()> {
        replace_file(
            &dir.join("current.json"),
            &serde_json::to_vec(self).map_err(storage)?,
            0o600,
        )
        .map_err(storage)
    }
}
struct Active {
    kit: Arc<Kit>,
    selection: Selection,
    worker: Option<process::Worker>,
}
static APPS: LazyLock<Mutex<BTreeMap<String, Active>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));
static WRITER: Mutex<()> = Mutex::new(());
fn load(dir: &Path, s: &Selection, firmware: u64) -> Result<Kit> {
    if s.hash.len() != 64 || !s.hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BAD);
    }
    let kit = Kit::decode(
        trusted_file(&dir.join(&s.hash), LIMIT as u64).map_err(storage)?,
        firmware,
    )?;
    if kit.hash != s.hash
        || dir.file_name().and_then(|n| n.to_str()) != Some(&kit.meta.id)
        || (native(&kit.meta.id) && s.uid != 0)
        || (!native(&kit.meta.id) && !(51000..51064).contains(&s.uid))
    {
        return Err(BAD);
    }
    Ok(kit)
}
const ASSETS: &str = "/usr/share/elysium/console/assets";

fn unpack(bytes: &[u8], firmware: u64) -> Result<Kit> {
    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(bytes)
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut decoded)
        .map_err(|_| BAD)?;
    Kit::decode(decoded, firmware)
}

fn seed_kit(id: &str, firmware: u64) -> Result<Kit> {
    let file = Path::new(ASSETS).join(format!("seed-{id}.elypkg.gz"));
    if file.try_exists().map_err(storage)? {
        return unpack(
            &trusted_file(&file, LIMIT as u64).map_err(storage)?,
            firmware,
        );
    }
    let old = Path::new(ASSETS).join(format!("seed-{id}.elypkg"));
    Kit::decode(trusted_file(&old, LIMIT as u64).map_err(storage)?, firmware)
}

pub(super) fn factory_selected(id: &str) -> Result<bool> {
    let selected: Selection = json_file(&app_dir(id)?.join("current.json")).map_err(storage)?;
    let seed = seed_kit(id, os()?)?;
    Ok(selected.hash == seed.hash
        && seed.meta.id == id
        && seed.meta.legacy == 0
        && selected.uid == 0)
}

fn factory(id: &str, dir: &Path, firmware: u64) -> Result<Selection> {
    let kit = seed_kit(id, firmware)?;
    if kit.meta.id != id || kit.meta.legacy != 0 || kit.meta.version != "1.0.0" {
        return Err(BAD);
    }
    kit.save(dir)?;
    let selection = Selection {
        hash: kit.hash,
        enabled: true,
        uid: 0,
    };
    selection.save(dir)?;
    Ok(selection)
}
fn restore(id: &str, firmware: u64, launch: bool) -> Result<()> {
    let dir = app_dir(id)?;
    let file = dir.join("current.json");
    let mut s = if native(id) && !file.try_exists().map_err(storage)? {
        factory(id, &dir, firmware)?
    } else if !file.try_exists().map_err(storage)? {
        return Ok(());
    } else {
        json_file(&file).map_err(storage)?
    };
    if native(id) {
        // The legacy inode receipt is the commit point even if power was lost
        // between activating the native payload and saving the service selection.
        if let Some((counter, _, _)) = app_install::installed(id, firmware)? {
            let committed = dir.join(format!("generation-{counter}.json"));
            if committed.try_exists().map_err(storage)? {
                s = json_file(&committed).map_err(storage)?;
                s.save(&dir)?;
            }
        }
    }
    let kit = Arc::new(load(&dir, &s, firmware)?);
    let mut apps = APPS.lock().map_err(storage)?;
    if apps.contains_key(id)
        || apps.len() >= 66
        || (!native(id) && apps.values().any(|a| a.selection.uid == s.uid))
    {
        return Err(BAD);
    }
    let worker = if launch
        && s.enabled
        && (!native(id) || app_install::store::ready(id, firmware).is_ok())
    {
        // A service that fails its readiness probe is still installed. Reserve
        // its uid and retain the entry so it can be retried or updated.
        process::launch(&kit, s.uid)
            .map_err(|e| {
                eprintln!("App {id} did not become ready: {e}");
            })
            .ok()
    } else {
        None
    };
    apps.insert(
        id.into(),
        Active {
            kit,
            selection: s,
            worker,
        },
    );
    Ok(())
}
pub(crate) fn boot() -> Result<()> {
    let firmware = os()?;
    let volume = data::open_root().map_err(storage)?;
    application_data::private_child(&volume, ROOT).map_err(storage)?;
    {
        let _guard = WRITER.lock().map_err(storage)?;
        let mut others = Vec::new();
        for f in fs::read_dir(root()).map_err(storage)? {
            let f = f.map_err(storage)?;
            if let Some(id) = f.file_name().to_str()
                && valid(id)
                && !native(id)
                && f.file_type().map_err(storage)?.is_dir()
            {
                others.push(id.to_string());
            }
        }
        for id in ["world", "chat"]
            .into_iter()
            .chain(others.iter().map(String::as_str))
        {
            if let Err(e) = restore(id, firmware, true) {
                eprintln!("App {id} could not be restored: {e}")
            }
        }
    }
    Ok(())
}

#[path = "app_bootstrap.rs"]
pub(super) mod bootstrap;

pub(crate) fn list() -> Result<Value> {
    let firmware = os()?;
    let apps = APPS.lock().map_err(storage)?;
    let mut values = apps
        .values()
        .map(|a| {
            let mut v = a.kit.description();
            if native(&a.kit.meta.id) {
                v["interfaceVersion"] = json!(a.kit.meta.version);
                if let Some((counter, version, pending)) =
                    app_install::installed(&a.kit.meta.id, firmware)?
                {
                    v["version"] = json!(version);
                    v["counter"] = json!(counter);
                    v["pendingRestart"] = json!(pending);
                }
            }
            v["running"] = json!(a.worker.as_ref().is_some_and(|w| w.ready()));
            v["enabled"] = json!(a.selection.enabled);
            Ok(v)
        })
        .collect::<Result<Vec<_>>>()?;
    drop(apps);
    let mut bundled = bootstrap::status(firmware);
    for item in &mut values {
        let id = item["id"].as_str().ok_or(BAD)?.to_owned();
        if native(&id) && item["enabled"] == true {
            let running = item["running"] == true && app_services::runtime_ready(&id);
            item["running"] = json!(running);
            if !running {
                bundled[&id]["ready"] = json!(false);
            }
        }
    }
    Ok(json!({"api":1,"applications":values,"bundledApps":bundled}))
}
// Icons are part of the verified UI payload, independent of the service state.
pub(crate) fn app_icon(id: &str, query: &str) -> Result<Vec<u8>> {
    let apps = APPS.lock().map_err(storage)?;
    let app = apps.get(id).ok_or("not_installed")?;
    let kit = &app.kit;
    icon::read(kit.view(), native(id), &kit.hash, query).ok_or("not_installed")
}
pub(crate) fn frontend(id: &str) -> Result<Vec<u8>> {
    let apps = APPS.lock().map_err(storage)?;
    let a = apps.get(id).ok_or("not_installed")?;
    if !a.selection.enabled {
        return Err("app_stopped");
    }
    Ok(a.kit.view().to_vec())
}
pub(crate) fn connect(id: &str) -> Result<UnixStream> {
    let apps = APPS.lock().map_err(storage)?;
    let worker = apps
        .get(id)
        .and_then(|a| a.worker.as_ref())
        .ok_or("app_stopped")?;
    worker.connect()
}
pub(crate) fn rpc(id: &str, body: &[u8]) -> Result<Value> {
    if native(id) || body.len() > 65536 || !valid(id) {
        return Err(BAD);
    }
    let mut sock = connect(id)?;
    let data: Value = serde_json::from_slice(body).map_err(|_| BAD)?;
    if !data.is_object() {
        return Err(BAD);
    }
    let mut line = serde_json::to_vec(&data).map_err(|_| BAD)?;
    line.push(b'\n');
    sock.write_all(&line).map_err(storage)?;
    let mut buf = vec![];
    use std::io::BufRead;
    io::BufReader::new(sock.take(65537))
        .read_until(b'\n', &mut buf)
        .map_err(storage)?;
    if buf.len() > 65536 {
        return Err(BAD);
    }
    serde_json::from_slice(&buf).map_err(|_| "app_invalid_reply")
}
fn same_owner(old: &Kit, new: &Kit) -> Result<()> {
    if old.meta.repository != new.meta.repository
        || old.meta.id != new.meta.id
        || old.meta.permissions != new.meta.permissions
    {
        return Err("source_mismatch");
    }
    if old.meta.counter >= new.meta.counter
        || app_release::version(&old.meta.version)? >= app_release::version(&new.meta.version)?
    {
        return Err("not_newer");
    }
    Ok(())
}
fn eligible(kit: &Kit, firmware: u64) -> Result<()> {
    let m = &kit.meta;
    if native(&m.id) {
        if m.legacy == 0 {
            return Err(BAD);
        }
        if let Some((counter, version, pending)) = app_install::installed(&m.id, firmware)? {
            if pending
                || counter >= m.counter
                || app_release::version(&version)? >= app_release::version(&m.version)?
            {
                return Err("not_newer");
            }
        }
    }
    let apps = APPS.lock().map_err(storage)?;
    if let Some(a) = apps.get(&m.id) {
        same_owner(&a.kit, kit)?
    } else if native(&m.id) {
        return Err(IO);
    } else {
        let dir = root().join(&m.id);
        if dir.join("current.json").try_exists().map_err(storage)? {
            return Err(IO);
        }
        let file = dir.join("removed.json");
        if file.try_exists().map_err(storage)? {
            let floor: Manifest = json_file(&file).map_err(storage)?;
            let same = m.counter == floor.counter
                && m.version == floor.version
                && m.sha256 == floor.sha256;
            if m.id != floor.id
                || m.repository != floor.repository
                || (!same
                    && (m.counter <= floor.counter
                        || app_release::version(&m.version)?
                            <= app_release::version(&floor.version)?))
            {
                return Err("source_mismatch");
            }
        }
    }
    Ok(())
}
fn install(kit: Kit, firmware: u64) -> Result<Value> {
    install_mode(kit, firmware, true)
}
fn install_mode(kit: Kit, firmware: u64, launch: bool) -> Result<Value> {
    let _write = WRITER.try_lock().map_err(|_| BUSY)?;
    eligible(&kit, firmware)?;
    let id = kit.meta.id.clone();
    let m = &kit.meta;
    let dir = app_dir(&id)?;
    let legacy = if native(&id) {
        let payload = kit.bytes[kit.bytes.len() - m.legacy..].to_vec();
        let release = app_release::Release {
            app: id.clone(),
            repository: m.repository.clone(),
            min_os: m.min_os,
            api: 1,
            counter: m.counter,
            version: m.version.clone(),
            bytes: m.legacy as u64,
            sha256: bundle::hex_sha256(&payload),
        };
        Some(app_install::verify(&release, payload)?)
    } else {
        None
    };
    let apps = APPS.lock().map_err(storage)?;
    let uid = if let Some(app) = apps.get(&id) {
        app.selection.uid
    } else {
        (51000..51064)
            .find(|i| !apps.values().any(|v| v.selection.uid == *i))
            .ok_or("application_limit")?
    };
    let selection = Selection {
        hash: kit.hash.clone(),
        enabled: apps.get(&id).is_none_or(|a| a.selection.enabled),
        uid,
    };
    // WRITER serializes modifications. Keep unrelated applications readable
    // during file I/O, readiness probes and native service restarts.
    drop(apps);
    if native(&id) && app_install::completion(&id, firmware)?.is_none() {
        if !factory_selected(&id)? || !app_install::store::empty_slot(&id)? {
            return Err("application_receipt_missing_or_incomplete");
        }
        // A pin from a different activation is not a virgin installation.
        for entry in fs::read_dir(&dir).map_err(storage)? {
            let file = entry.map_err(storage)?;
            if file
                .file_name()
                .to_string_lossy()
                .starts_with("generation-")
            {
                let pin: Selection = json_file(&file.path()).map_err(storage)?;
                if pin.hash != selection.hash
                    || pin.uid != selection.uid
                    || pin.enabled != selection.enabled
                    || file.file_name() != format!("generation-{}.json", m.counter).as_str()
                {
                    return Err("install_interrupted");
                }
            }
        }
    }
    kit.save(&dir)?;
    let previous = APPS
        .lock()
        .map_err(storage)?
        .get_mut(&id)
        .and_then(|a| a.worker.take());
    drop(previous);
    let result = (|| {
        let worker = if launch && selection.enabled {
            Some(process::launch(&kit, uid)?)
        } else {
            None
        };
        if let Some(verified) = legacy {
            let pin = dir.join(format!("generation-{}.json", m.counter));
            replace_file(
                &pin,
                &serde_json::to_vec(&selection).map_err(storage)?,
                0o600,
            )
            .map_err(storage)?;
            if let Err(reason) = app_install::install(verified, firmware) {
                let _ = fs::remove_file(pin);
                return Err(reason);
            }
            // The committed generation pin is authoritative even after power loss.
            let _ = selection.save(&dir);
        } else {
            selection.save(&dir)?
        }
        Ok(worker)
    })();
    let mut apps = APPS.lock().map_err(storage)?;
    let worker = match result {
        Ok(w) => w,
        Err(e) => {
            if launch
                && let Some(old) = apps.get_mut(&id)
                && old.selection.enabled
            {
                old.worker = Some(
                    process::launch(&old.kit, old.selection.uid)
                        .map_err(|_| "app_restore_failed")?,
                );
            }
            return Err(e);
        }
    };
    let desc = kit.description();
    let old = apps.insert(
        id.clone(),
        Active {
            kit: Arc::new(kit),
            selection,
            worker,
        },
    );
    drop(apps);
    if let Some(previous) = old {
        // The preceding generation is no longer selected. Factory seeds
        // remain on the read-only image and can be imported on first boot.
        if native(&id) {
            let _ =
                fs::remove_file(dir.join(format!("generation-{}.json", previous.kit.meta.counter)));
        }
        if !native(&id)
            || json_file::<Selection>(&dir.join("current.json"))
                .is_ok_and(|s| desc["sha256"].as_str() == Some(s.hash.as_str()))
        {
            let _ = fs::remove_file(dir.join(&previous.kit.hash));
        }
    }
    Ok(desc)
}
pub(crate) fn install_online(
    r: &app_release::Release,
    bytes: Vec<u8>,
    firmware: u64,
) -> Result<()> {
    let kit = Kit::decode(app_release::checked_payload(r, bytes)?, firmware)?;
    let m = &kit.meta;
    if m.id != r.app
        || m.version != r.version
        || m.counter != r.counter
        || m.repository != r.repository
        || m.min_os != r.min_os
    {
        return Err(BAD);
    }
    install(kit, firmware).map(|_| ())
}
pub(crate) fn inspect(bytes: Vec<u8>, commit: bool) -> Result<Value> {
    let firmware = os()?;
    let kit = Kit::decode(bytes, firmware)?;
    if !commit {
        eligible(&kit, firmware)?;
        return Ok(kit.description());
    }
    let guard = access_policy::app_install_guard().map_err(|_| BUSY)?;
    guard.validate().map_err(|_| BUSY)?;
    install(kit, firmware)
}
pub(crate) fn manage(
    id: &str,
    action: &str,
    expected: Option<&str>,
    reauthorize: impl Fn() -> bool,
) -> Result<Value> {
    if !valid(id) || native(id) {
        return Err("protected_application");
    }
    if matches!(action, "check" | "update") {
        let old = APPS
            .lock()
            .map_err(storage)?
            .get(id)
            .map(|a| Arc::clone(&a.kit))
            .ok_or("not_installed")?;
        let bytes = app_release::public_kit(id, &old.meta.repository)?;
        if !reauthorize() {
            return Err("permission_denied");
        }
        let new = Kit::decode(bytes, os()?)?;
        if new.meta.id != id || new.meta.repository != old.meta.repository {
            return Err("source_mismatch");
        }
        if new.hash == old.hash {
            return Ok(json!({"current":true}));
        }
        same_owner(&old, &new)?;
        if action == "check" {
            return Ok(new.description());
        }
        if expected != Some(&new.hash) {
            return Err("release_changed");
        }
        let guard = access_policy::app_install_guard().map_err(|_| BUSY)?;
        guard.validate().map_err(|_| BUSY)?;
        if APPS
            .lock()
            .map_err(storage)?
            .get(id)
            .is_none_or(|a| a.kit.hash != old.hash)
        {
            return Err("release_changed");
        }
        return install(new, os()?);
    }
    let guard = access_policy::app_install_guard().map_err(|_| BUSY)?;
    let _write = WRITER.try_lock().map_err(|_| BUSY)?;
    let mut apps = APPS.lock().map_err(storage)?;
    let app = apps.get_mut(id).ok_or("not_installed")?;
    if expected != Some(&app.kit.hash) {
        return Err("release_changed");
    }
    let dir = app_dir(id)?;
    guard.validate().map_err(|_| BUSY)?;
    let mut selection = app.selection.clone();
    match action {
        "start" => {
            if !app.worker.as_ref().is_some_and(|w| w.ready()) {
                drop(app.worker.take());
                let worker = process::launch(&app.kit, selection.uid)?;
                selection.enabled = true;
                selection.save(&dir)?;
                app.worker = Some(worker);
            }
            app.selection = selection;
        }
        "stop" => {
            selection.enabled = false;
            selection.save(&dir)?;
            app.selection = selection;
            drop(app.worker.take());
        }
        "uninstall" => {
            replace_file(
                &dir.join("removed.json"),
                &serde_json::to_vec(&app.kit.meta).map_err(storage)?,
                0o600,
            )
            .map_err(storage)?;
            fs::remove_file(dir.join("current.json")).map_err(storage)?;
            File::open(&dir)
                .and_then(|f| f.sync_all())
                .map_err(storage)?;
            apps.remove(id);
            // Preserve private state and the signed publisher/version floor only.
            for f in fs::read_dir(&dir).map_err(storage)? {
                let f = f.map_err(storage)?;
                if f.file_type().map_err(storage)?.is_file()
                    && f.file_name()
                        .to_str()
                        .is_some_and(|n| n.len() == 64 && n.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    fs::remove_file(f.path()).map_err(storage)?;
                }
            }
        }
        _ => return Err(BAD),
    }
    Ok(json!({"ok":true}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn example() -> Kit {
        Kit {
            meta: Manifest {
                id: "timer".into(),
                name: "Timer".into(),
                repository: "apps/timer".into(),
                version: "1.0.0".into(),
                counter: 1,
                api: 1,
                min_os: 1283,
                ui: 1,
                service: 1,
                legacy: 0,
                sha256: "0".repeat(64),
                permissions: vec!["private-state".into()],
            },
            bytes: vec![0; 2],
            offset: 0,
            hash: "0".repeat(64),
        }
    }
    fn native(version: &str, counter: u64, legacy: usize) -> Kit {
        let mut kit = example();
        kit.meta.id = "world".into();
        kit.meta.repository = "echoe-starely/elysium-world".into();
        kit.meta.permissions = vec!["native".into()];
        kit.meta.version = version.into();
        kit.meta.counter = counter;
        kit.meta.legacy = legacy;
        kit
    }
    #[test]
    fn app_ids_cannot_escape_data_root() {
        for id in [
            "", "a", "/a", "..", "a..b", "a/../b", "a-", "a_1", "world/", "Chat", "-one", "a%2fb",
            "中文",
        ] {
            assert!(!valid(id));
        }
        assert!(valid("sample-app2"));
        assert!(!valid(&"a".repeat(41)));
    }
    #[test]
    fn app_upgrade_pins_the_owner_id_and_privileges() {
        let old = example();
        let mut new = example();
        new.meta.counter = 2;
        assert_eq!(same_owner(&old, &new), Err("not_newer"));
        new.meta.version = "1.0.1".into();
        assert!(same_owner(&old, &new).is_ok());
        new.meta.repository = "other/team".into();
        assert_eq!(same_owner(&old, &new), Err("source_mismatch"));
        new.meta.repository = old.meta.repository.clone();
        new.meta.permissions = vec!["native".into()];
        assert_eq!(same_owner(&old, &new), Err("source_mismatch"));
        new.meta.permissions = old.meta.permissions.clone();
        new.meta.id = "chat".into();
        assert_eq!(same_owner(&old, &new), Err("source_mismatch"));
    }
    #[test]
    fn bundled_native_app_replaces_only_older_installs() {
        let current = native("1.1.2", 5, 1024);
        for (version, counter, replace) in [
            ("1.1.3", 6, true),
            ("1.1.2", 5, false),
            ("1.1.1", 4, false),
            ("1.1.2", 6, false),
            ("1.1.3", 4, false),
            ("1.1.1", 8, false),
        ] {
            let candidate = native(version, counter, 1024);
            assert_eq!(same_owner(&current, &candidate).is_ok(), replace);
        }
    }
    #[test]
    fn malformed_headers_cannot_select_an_executable() {
        for n in 0..86 {
            let mut b = vec![255u8; n];
            if n >= 8 {
                b[..8].copy_from_slice(MAGIC);
            }
            assert!(matches!(Kit::decode(b, 1283), Err(BAD)));
        }
        assert!(matches!(rpc("world", b"{}"), Err(BAD)));
        assert!(matches!(rpc("chat", b"{}"), Err(BAD)));
    }
}
