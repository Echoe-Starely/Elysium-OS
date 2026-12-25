//! Root service data on the verified shared volume; never falls back to a slot.
use super::*;
use std::os::fd::FromRawFd;

pub(super) fn private_child(parent: &File, name: &str) -> io::Result<File> {
    if name.is_empty() || name.contains('/') || matches!(name, "." | "..") {
        return Err(refused("invalid data directory name"));
    }
    let name = CString::new(name).map_err(io::Error::other)?;
    if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(error);
        }
    }
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let directory = unsafe { File::from_raw_fd(fd) };
    let meta = directory.metadata()?;
    if meta.uid() != 0 || meta.mode() & 0o7777 != 0o700 || meta.dev() != parent.metadata()?.dev() {
        return Err(refused(
            "application data must be private on the shared volume",
        ));
    }
    directory.sync_all()?;
    parent.sync_all()?;
    Ok(directory)
}

pub fn application_data_directory(id: &str) -> io::Result<PathBuf> {
    if unsafe { libc::geteuid() } != 0 || !crate::native_applications::valid_id(id) {
        return Err(refused(
            "application data requires local root and an installed application",
        ));
    }
    let guard = crate::system_mutation::PersistentData::acquire()?;
    let observe = || {
        crate::native_applications::local()
            .map_err(|_| refused("application catalogue unavailable"))?
            .installed(id)
            .map_err(|_| refused("application is not installed"))
    };
    let revision = observe()?.revision();
    let root = data::open_root()?;
    let applications = private_child(&root, "applications")?;
    let directory = private_child(&applications, id)?;
    let path = Path::new(data::DATA_ROOT).join("applications").join(id);
    let named = crate::package_candidate_resources::open_directory(&path)?.metadata()?;
    let opened = directory.metadata()?;
    if (named.dev(), named.ino()) != (opened.dev(), opened.ino())
        || data::open_root()?.metadata()?.dev() != opened.dev()
        || observe()?.revision() != revision
    {
        return Err(refused("application data identity changed"));
    }
    guard.validate()?;
    Ok(path)
}

pub(crate) fn chat_data_directory() -> io::Result<File> {
    let open = crate::package_candidate_resources::open_directory;
    match application_data_directory("elysium.chat") {
        Ok(path) => open(&path),
        Err(original) => {
            // The former Chat writer used create_dir_all with the device umask.
            // Upgrade only its identified, root-owned records on the verified Data mount.
            let guard = crate::system_mutation::PersistentData::acquire()?;
            if crate::native_applications::local()
                .ok()
                .and_then(|catalogue| catalogue.installed("elysium.chat").ok())
                .is_none()
            {
                return Err(original);
            }
            let root = data::open_root()?;
            let parent_path = Path::new(data::DATA_ROOT).join("applications");
            let parent = open(&parent_path)?;
            let chat = open(&parent_path.join("elysium.chat"))?;
            let device = root.metadata()?.dev();
            if !upgrade_old_chat_dirs(device, &parent, &chat)? {
                return Err(original);
            }
            guard.validate()?;
            drop(guard);
            open(&application_data_directory("elysium.chat")?)
        }
    }
}

fn upgrade_old_chat_dirs(device: u64, parent: &File, chat: &File) -> io::Result<bool> {
    let mut needs_upgrade = false;
    for directory in [parent, chat] {
        let m = directory.metadata()?;
        if m.uid() != 0 || m.dev() != device || !matches!(m.mode() & 0o7777, 0o700 | 0o750 | 0o755)
        {
            return Ok(false);
        }
        needs_upgrade |= m.mode() & 0o7777 != 0o700;
    }
    if !needs_upgrade {
        return Ok(false);
    }
    let Some(bytes) =
        super::private_state::read_bounded(chat, c"chat-state.json", 2 * 1024 * 1024)?
    else {
        return Ok(false);
    };
    let record: serde_json::Value = serde_json::from_slice(&bytes)?;
    if record["schemaVersion"] != 1
        || !record["qq"]["environment"].is_string()
        || !record["persona"].is_object()
    {
        return Ok(false);
    }
    for directory in [chat, parent] {
        directory.set_permissions(fs::Permissions::from_mode(0o700))?;
        directory.sync_all()?;
    }
    Ok(true)
}

pub fn storage_pool_snapshot() -> io::Result<serde_json::Value> {
    let root = data::open_root()?;
    storage_pool_snapshot_at(&root)
}
pub(super) fn storage_pool_snapshot_at(root: &File) -> io::Result<serde_json::Value> {
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(root.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let stat = unsafe { stat.assume_init() };
    let (capacity, used, available, reserved) =
        geometry(stat.f_blocks, stat.f_bfree, stat.f_bavail, stat.f_frsize)?;
    let observed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    Ok(serde_json::json!({
        "schemaVersion":1,"source":"openwrt","readOnly":true,
        "observedAtEpochSeconds":observed,"capacityBytes":capacity,"usedBytes":used,
        "availableBytes":available,"reservedBytes":reserved,
        "quotaSupported":false,"resizeSupported":false
    }))
}

fn geometry(blocks: u64, free: u64, available: u64, size: u64) -> io::Result<(u64, u64, u64, u64)> {
    if size == 0 || available > free || free > blocks {
        return Err(refused("invalid shared volume geometry"));
    }
    let bytes = |n: u64| {
        n.checked_mul(size)
            .ok_or_else(|| refused("shared volume size overflow"))
    };
    let capacity = bytes(blocks)?;
    if capacity == 0 || capacity > 16 * 1024u64.pow(4) {
        return Err(refused("unsupported shared volume size"));
    }
    Ok((
        capacity,
        bytes(blocks - free)?,
        bytes(available)?,
        bytes(free - available)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identified_old_chat_layout_can_be_made_private() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let path =
            std::env::temp_dir().join(format!("elysium-chat-upgrade-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        fs::create_dir(path.join("elysium.chat")).unwrap();
        let parent = File::open(&path).unwrap();
        let dir = File::open(path.join("elysium.chat")).unwrap();
        let dev = parent.metadata().unwrap().dev();
        parent
            .set_permissions(fs::Permissions::from_mode(0o755))
            .unwrap();
        dir.set_permissions(fs::Permissions::from_mode(0o755))
            .unwrap();
        assert!(!upgrade_old_chat_dirs(dev, &parent, &dir).unwrap());
        super::super::private_state::replace(
            &dir,
            c"chat-state.json",
            br#"{"schemaVersion":1,"qq":{"environment":"managed"},"persona":{}}"#,
        )
        .unwrap();
        dir.set_permissions(fs::Permissions::from_mode(0o777))
            .unwrap();
        assert!(!upgrade_old_chat_dirs(dev, &parent, &dir).unwrap());
        dir.set_permissions(fs::Permissions::from_mode(0o755))
            .unwrap();
        assert!(upgrade_old_chat_dirs(dev, &parent, &dir).unwrap());
        for directory in [&dir, &parent] {
            assert_eq!(directory.metadata().unwrap().mode() & 0o7777, 0o700);
        }
        fs::remove_file(path.join("elysium.chat/chat-state.json")).unwrap();
        fs::remove_dir(path.join("elysium.chat")).unwrap();
        fs::remove_dir(path).unwrap();
    }

    #[test]
    fn space_accounting_separates_reserved_blocks_and_rejects_overflow() {
        assert_eq!(
            geometry(100, 40, 30, 4096).unwrap(),
            (409600, 245760, 122880, 40960)
        );
        for args in [
            (0, 0, 0, 4096),
            (10, 11, 1, 4096),
            (10, 5, 6, 4096),
            (10, 5, 5, 0),
            (u64::MAX, 0, 0, 4096),
        ] {
            assert!(geometry(args.0, args.1, args.2, args.3).is_err());
        }
    }

    #[test]
    fn existing_links_files_and_public_data_directories_are_never_repaired() {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!("elysium-app-data-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let parent = File::open(&base).unwrap();
        let directory = private_child(&parent, "valid").unwrap();
        assert_eq!(
            directory.metadata().unwrap().ino(),
            private_child(&parent, "valid")
                .unwrap()
                .metadata()
                .unwrap()
                .ino()
        );
        fs::write(base.join("file"), b"preserve").unwrap();
        symlink("valid", base.join("link")).unwrap();
        fs::create_dir(base.join("public")).unwrap();
        fs::set_permissions(base.join("public"), fs::Permissions::from_mode(0o755)).unwrap();
        for name in ["file", "link", "public", "../escape", ".", ""] {
            assert!(private_child(&parent, name).is_err());
        }
        assert_eq!(fs::read(base.join("file")).unwrap(), b"preserve");
        assert_eq!(
            fs::symlink_metadata(base.join("public")).unwrap().mode() & 0o777,
            0o755
        );
        fs::remove_dir_all(&base).unwrap();
    }
}
