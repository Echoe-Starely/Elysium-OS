//! Each installed generation is an immutable, root-only image on Data (noexec).
//! Only the installed, verified code crosses a system upgrade. No init scripts,
//! privileged launchers, vault or paths or permissions from Data enter the new root.
//! The activation xattr pins the image, so a rollback selects the old image too.
use super::super::{application_data, data, refused, replace_file};
use super::*;
use sha2::{Digest, Sha256};

const APPS: [&str; 2] = ["world", "chat"];
const DIRECTORY: &str = "installed-apps";
type Code = BTreeMap<String, Vec<u8>>;

fn read_one(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_code(path, false)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(failure)?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err(INVALID);
    }
    Ok(bytes)
}

fn collect(path: &Path, app: &str, update: Option<(&[u8], &ModuleIndex)>) -> Result<Code> {
    let mut code = Code::new();
    if app == "world" {
        let bytes = match update {
            Some((payload, _)) => payload.to_vec(),
            None => read_one(path, 64 * MIB)?,
        };
        if !world_elf(&bytes) {
            return Err(INVALID);
        }
        code.insert("world-core".into(), bytes);
    } else if app == "chat" {
        open_code(path, true)?;
        if let Some((payload, index)) = update
            && complete_chat(index)
        {
            for (name, range) in index {
                code.insert(name.clone(), payload[range.clone()].to_vec());
            }
            return Ok(code);
        }
        if path.join(CHAT_RUNTIME).try_exists().map_err(failure)? {
            if update.is_some() {
                return Err(INVALID);
            }
            for name in chat_sources(path)? {
                let bytes = read_one(&path.join(&name), MIB)?;
                code.insert(name, bytes);
            }
            return complete_chat(&code).then_some(code).ok_or(INVALID);
        }
        for &name in CHAT_MODULES {
            let bytes = match update.and_then(|(p, index)| index.get(name).map(|r| &p[r.clone()])) {
                Some(bytes) => bytes.to_vec(),
                None => read_one(&path.join(name), MIB)?,
            };
            code.insert(name.into(), bytes);
        }
    } else {
        return Err(INVALID);
    }
    Ok(code)
}

// The only independently released update for the old, OS-bound installer
// was v1.0.1. Pin the *actual* signed files, including r1281's distinct
// factory world-core. Never guess a version from the available release.
fn legacy(receipt: &Receipt, code: &Code) -> Result<()> {
    let known = match (receipt.builtin, receipt.version.as_str(), receipt.counter) {
        (true, "1.0.0", 1) | (false, "1.0.1", 2) => true,
        _ => false,
    };
    let valid = match receipt.app.as_str() {
        "world" => {
            crate::system_update_bundle::hex_sha256(&code["world-core"])
                == if receipt.builtin {
                    "ac57e1939f499a22bbd02d41e3438893045c8210c4174fbb1eca9ae67f77a9a8"
                } else {
                    "a3c49de65066d0f23bbcbb20aa7d9473ca927027873bb4e9d8bedf4780ce1dc6"
                }
        }
        "chat" => {
            let mut sum = Sha256::new();
            for (name, body) in code {
                sum.update(name.as_bytes());
                sum.update([0]);
                sum.update(Sha256::digest(body));
            }
            format!("{:x}", sum.finalize())
                == "907b05a88fc3f4f5f274a8700bade77ae00db979a4f4f9d942f0a30edf9c65f7"
        }
        _ => false,
    };
    if known && valid {
        Ok(())
    } else {
        Err("unrecognized_legacy_application")
    }
}

struct Image {
    receipt: Receipt,
    code: Code,
    bytes: Vec<u8>,
    digest: String,
}

impl Image {
    fn new(receipt: Receipt, code: Code) -> Result<Self> {
        super::super::app_release::version(&receipt.version)?;
        let mut bytes = serde_json::to_vec(&serde_json::json!({
            "app": receipt.app, "api": 1, "counter":receipt.counter,
            "version":receipt.version, "builtin":receipt.builtin,
            "files":code.iter().map(|(name, body)| (name,body.len())).collect::<Vec<_>>(),
        }))
        .map_err(|_| FAILED)?;
        bytes.push(b'\n');
        for body in code.values() {
            bytes.extend_from_slice(body);
        }
        let digest = crate::system_update_bundle::hex_sha256(&bytes);
        Ok(Self {
            receipt,
            code,
            bytes,
            digest,
        })
    }

    fn active(base: &Path, app: &str, os: u64) -> Result<Self> {
        let path = target(base, app)?;
        let current = read_receipt(&open_code(&path, app == "chat")?)?;
        let receipt = match current {
            Some(r) if r.app == app && r.os == os && r.activated => r,
            None if os == 1281 => Receipt {
                app: app.into(),
                os,
                counter: 1,
                version: "1.0.0".into(),
                boot: boot_mode::boot_id().map_err(failure)?,
                activated: true,
                generation: None,
                builtin: true,
            },
            _ => return Err("application_receipt_missing_or_incomplete"),
        };
        let image = Self::new(receipt, collect(&path, app, None)?)?;
        match image.receipt.generation.as_deref() {
            Some(id) if id == image.digest => (),
            None if os == 1281 => legacy(&image.receipt, &image.code)?,
            _ => return Err("installed_application_changed"),
        }
        Ok(image)
    }

    fn verify(&self, volume: &Path) -> Result<()> {
        let relative = Path::new(DIRECTORY).join(&self.receipt.app);
        check_directory_chain(volume, &relative).map_err(failure)?;
        let file = open_code(&volume.join(relative).join(&self.digest), false)?;
        let meta = file.metadata().map_err(failure)?;
        if meta.nlink() != 1 || meta.mode() & 0o7777 != 0o600 || !matches_code(&file, &self.bytes)?
        {
            return Err("application_storage_changed");
        }
        Ok(())
    }

    fn persist(&self, keep: Option<&str>) -> Result<()> {
        let root = data::open_root().map_err(failure)?;
        let apps = application_data::private_child(&root, DIRECTORY).map_err(failure)?;
        let dir = application_data::private_child(&apps, &self.receipt.app).map_err(failure)?;
        let volume = Path::new(data::DATA_ROOT);
        let path = volume.join(DIRECTORY).join(&self.receipt.app);
        let file = path.join(&self.digest);
        if !file.try_exists().map_err(failure)? {
            replace_file(&file, &self.bytes, 0o600).map_err(failure)?;
        }
        self.verify(volume)?;
        // The writer lock covers publication. Retain the live generation and
        // its proposed successor until the activation transaction completes.
        for entry in fs::read_dir(&path).map_err(failure)? {
            let entry = entry.map_err(failure)?;
            let name = entry.file_name();
            if keep.is_some()
                && let Some(id) = name.to_str()
                && id.len() == 64
                && id.bytes().all(|b| b.is_ascii_hexdigit())
                && id != self.digest
                && Some(id) != keep
                && entry.file_type().map_err(failure)?.is_file()
            {
                fs::remove_file(entry.path()).map_err(failure)?;
            }
        }
        dir.sync_all().map_err(failure)
    }

    fn project(&self, base: &Path, os: u64) -> Result<()> {
        let app = &self.receipt.app;
        let path = target(base, app)?;
        let chat = app == "chat";
        open_code(&path, chat)?;
        let full = chat && complete_chat(&self.code);
        if full {
            if !self.code.keys().all(|n| chat_source(n)) {
                return Err(INVALID);
            }
            for name in chat_sources(&path)? {
                if !self.code.contains_key(&name) {
                    fs::remove_file(path.join(name)).map_err(failure)?;
                }
            }
        }
        for (name, bytes) in &self.code {
            let dest = if chat { path.join(name) } else { path.clone() };
            if full && !dest.try_exists().map_err(failure)? {
                write_code(&dest, bytes, 0o644)?;
                continue;
            }
            let original = open_code(&dest, false)?;
            let mode = original.metadata().map_err(failure)?.mode() & 0o777;
            if !chat && mode & 0o111 == 0 {
                return Err(FAILED);
            }
            if !matches_code(&original, bytes)? {
                // Only the unarmed, disposable candidate is modified.
                // Release its previous extents before allocating the replacement.
                drop(original);
                fs::remove_file(&dest).map_err(failure)?;
                write_code(&dest, bytes, mode)?;
                File::open(dest.parent().unwrap())
                    .and_then(|d| d.sync_all())
                    .map_err(failure)?;
            }
        }
        let mut receipt = self.receipt.clone();
        if full {
            open_code(&path, true)?.sync_all().map_err(failure)?;
        }
        receipt.os = os;
        receipt.generation = Some(self.digest.clone());
        seal(&open_code(&path, chat)?, &receipt, 0)?;
        if Self::active(base, app, os)?.digest != self.digest {
            return Err(FAILED);
        }
        Ok(())
    }
}

// Missing xattrs, interrupted activation and a receipt for the wrong OS must
// never be mistaken for an empty factory slot.
fn pristine(path: &Path, app: &str) -> Result<bool> {
    let code = open_code(path, app == "chat")?;
    if read_receipt(&code)?.is_some() {
        return Ok(false);
    }
    let empty = |file: File| {
        let meta = file.metadata().map_err(failure)?;
        Ok(meta.len() == 0 && meta.nlink() == 1)
    };
    if app == "world" {
        return empty(code);
    }
    for name in CHAT_MODULES {
        if !empty(open_code(&path.join(name), false)?)? {
            return Ok(false);
        }
    }
    Ok(app == "chat")
}

pub(in super::super) fn empty_slot(app: &str) -> Result<bool> {
    pristine(&target(Path::new("/"), app)?, app)
}

pub(in super::super) fn ready(app: &str, os: u64) -> Result<()> {
    Image::active(Path::new("/"), app, os)?.verify(Path::new(data::DATA_ROOT))
}

pub(super) fn stage_install(
    path: &Path,
    receipt: &Receipt,
    payload: &[u8],
    index: &ModuleIndex,
) -> Result<String> {
    let keep = match Image::active(Path::new("/"), &receipt.app, receipt.os) {
        Ok(active) => {
            active.verify(Path::new(data::DATA_ROOT))?;
            Some(active.digest)
        }
        // A new installation has no sealed system receipt yet. The first
        // complete bundle creates both the persistent generation and the
        // system receipt; later installations still verify the active image.
        Err("application_receipt_missing_or_incomplete")
            if pristine(path, &receipt.app)?
                && super::super::app_platform::factory_selected(&receipt.app)? =>
        {
            None
        }
        Err(error) => return Err(error),
    };
    let new = Image::new(
        receipt.clone(),
        collect(path, &receipt.app, Some((payload, index)))?,
    )?;
    new.persist(keep.as_deref())?;
    Ok(new.digest)
}

fn convert(error: &'static str) -> io::Error {
    refused(error)
}

// Size only the application code projected into the new root. Runtime
// data and the host's browser sandbox stay in their own locations. This
// preflight never substitutes for the receipt and content checks in carry.
pub(in super::super) fn projection_demand(base: &Path, unit: u64) -> io::Result<(u64, u64)> {
    if !unit.is_power_of_two() {
        return Err(refused("invalid application allocation unit"));
    }
    let mut total = 0u64;
    let mut files = 0u64;
    let mut add = |path: &Path| -> io::Result<()> {
        let size = open_code(path, false).map_err(convert)?.metadata()?.len();
        total = size.checked_next_multiple_of(unit)
            .and_then(|n| total.checked_add(n))
            .ok_or_else(|| refused("application allocation overflow"))?;
        files += 1;
        Ok(())
    };
    add(&target(base, "world").map_err(convert)?)?;
    let chat = target(base, "chat").map_err(convert)?;
    open_code(&chat, true).map_err(convert)?;
    if chat.join(CHAT_RUNTIME).try_exists()? {
        for name in chat_sources(&chat).map_err(convert)? {
            add(&chat.join(name))?;
        }
    } else {
        for &name in CHAT_MODULES {
            add(&chat.join(name))?;
        }
    }
    Ok((total, files))
}

pub(in super::super) fn carry(candidate: &Path, old: u64, next: u64, api: u32) -> io::Result<()> {
    if api != 1 || next <= old {
        return Err(refused("incompatible application interface"));
    }
    for app in APPS {
        let live = Image::active(Path::new("/"), app, old).map_err(convert)?;
        if old == 1281 {
            live.persist(None).map_err(convert)?;
        } else {
            live.verify(Path::new(data::DATA_ROOT)).map_err(convert)?;
        }
        live.project(candidate, next).map_err(convert)?;
    }
    Ok(())
}

pub(in super::super) fn proof(
    base: &Path,
    volume: &Path,
    os: u64,
) -> io::Result<serde_json::Value> {
    let mut value = serde_json::json!({});
    for app in APPS {
        let image = Image::active(base, app, os).map_err(convert)?;
        image.verify(volume).map_err(convert)?;
        value[app] = serde_json::Value::String(image.digest);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn whole_chat_generation_follows_the_app_and_keeps_host_tools() {
        let temp = std::env::temp_dir().join(format!("chat-generation-{}", std::process::id()));
        let dir = temp.join(CHAT);
        fs::create_dir_all(&dir).unwrap();
        for name in [
            "native-jail",
            "chat_credential_vault.py",
            "chat_obsolete.py",
            "worker.py",
        ] {
            write_code(&dir.join(name), b"base", 0o644).unwrap();
        }
        let mut index = ModuleIndex::new();
        for name in CHAT_ENTRYPOINTS.into_iter().chain(["chat_future.py"]) {
            index.insert(name.to_string(), 0..3);
        }
        let code = collect(&dir, "chat", Some((b"new", &index))).unwrap();
        let installed = Image::new(
            Receipt {
                app: "chat".into(),
                os: 1295,
                counter: 17,
                version: "2.0.1".into(),
                activated: true,
                generation: None,
                builtin: false,
                boot: "00000000-0000-4000-8000-000000000001".into(),
            },
            code,
        )
        .unwrap();
        for os in [1296, 1297] {
            installed.project(&temp, os).unwrap();
            assert_eq!(
                Image::active(&temp, "chat", os).unwrap().digest,
                installed.digest
            );
            assert_eq!(fs::read(dir.join("chat_future.py")).unwrap(), b"new");
            assert!(!dir.join("chat_obsolete.py").exists());
            for name in ["native-jail", "chat_credential_vault.py"] {
                assert_eq!(fs::read(dir.join(name)).unwrap(), b"base");
            }
        }
        fs::write(dir.join("worker.py"), b"changed").unwrap();
        assert!(Image::active(&temp, "chat", 1297).is_err());
        fs::remove_dir_all(temp).unwrap();
    }
    #[test]
    fn only_empty_unsealed_slots_are_pristine() {
        let base = std::env::temp_dir().join(format!("elysium-factory-{}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&base).unwrap();
        for name in CHAT_MODULES {
            write_code(&base.join(name), b"", 0o644).unwrap();
        }
        assert_eq!(pristine(&base, "chat"), Ok(true));
        let file = base.join(CHAT_MODULES[0]);
        assert_eq!(pristine(&file, "world"), Ok(true));
        fs::write(&file, b"keep").unwrap();
        assert_eq!(pristine(&file, "world"), Ok(false));
        assert_eq!(pristine(&base, "chat"), Ok(false));
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn app_generation_survives_multiple_os_updates_and_excludes_runtime() {
        let temp = std::env::temp_dir().join(format!("elysium-store-{}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&temp).unwrap();
        let chat = temp.join(CHAT);
        fs::create_dir_all(&chat).unwrap();
        for name in CHAT_MODULES {
            write_code(&chat.join(name), b"factory", 0o644).unwrap();
        }
        write_code(&chat.join("native-jail"), b"new-os", 0o755).unwrap();
        let receipt = Receipt {
            app: "chat".into(),
            os: 1282,
            counter: 7,
            version: "2.3.4".into(),
            activated: true,
            generation: None,
            builtin: false,
            boot: "00000000-0000-4000-8000-000000000001".into(),
        };
        let idx = BTreeMap::from([("chat_archive.py".to_string(), 0..6)]);
        let code = collect(&chat, "chat", Some((b"update", &idx))).unwrap();
        let installed = Image::new(receipt, code).unwrap();
        let storage = temp.join(DIRECTORY).join("chat");
        fs::create_dir_all(&storage).unwrap();
        let saved = storage.join(&installed.digest);
        write_code(&saved, &installed.bytes, 0o600).unwrap();
        for os in [1283, 1284] {
            installed.project(&temp, os).unwrap();
            let live = Image::active(&temp, "chat", os).unwrap();
            assert_eq!(live.digest, installed.digest);
            live.verify(&temp).unwrap();
            assert_eq!(live.receipt.version, "2.3.4");
            assert_eq!(fs::read(chat.join("native-jail")).unwrap(), b"new-os");
            assert_eq!(fs::read(chat.join("chat_archive.py")).unwrap(), b"update");
        }
        fs::write(&saved, b"corrupt").unwrap();
        assert!(installed.verify(&temp).is_err());
        fs::write(chat.join("chat_archive.py"), b"tampered").unwrap();
        assert!(Image::active(&temp, "chat", 1284).is_err());
        fs::remove_dir_all(temp).unwrap();
    }
}
