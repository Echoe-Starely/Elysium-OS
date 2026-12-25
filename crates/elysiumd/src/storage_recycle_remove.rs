//! Bounded permanent removal from an already private recycle item.
use super::*;
use std::os::unix::ffi::OsStrExt;
const MAX_NODES: usize = 512;
const MAX_DEPTH: usize = 32;
struct Node {
    parent: File,
    name: CString,
    inode: u64,
    directory: bool,
}
fn too_large() -> io::Error {
    io::Error::from_raw_os_error(libc::E2BIG)
}
fn plan(
    parent: &File,
    name: &CStr,
    depth: usize,
    seen: &mut usize,
    nodes: &mut Vec<Node>,
) -> io::Result<()> {
    *seen += 1;
    if *seen > MAX_NODES || depth > MAX_DEPTH {
        return Err(too_large());
    }
    let handle = open_beneath(parent, name, libc::O_PATH)?;
    let meta = metadata(&handle)?;
    if meta.uid() != 0 {
        return Err(refused("untrusted removal entry"));
    }
    if meta.is_dir() {
        let directory = open_beneath(parent, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
        let held = directory.metadata()?;
        if held.ino() != meta.ino() || held.dev() != meta.dev() || held.mode() & 0o022 != 0 {
            return Err(refused("removal directory changed"));
        }
        for entry in fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))? {
            let name = entry?.file_name();
            let name = CString::new(name.as_bytes()).map_err(|_| invalid())?;
            plan(&directory, &name, depth + 1, seen, nodes)?;
        }
    }
    nodes.push(Node {
        parent: parent.try_clone()?,
        name: name.into(),
        inode: meta.ino(),
        directory: meta.is_dir(),
    });
    Ok(())
}
fn execute(nodes: Vec<Node>) -> io::Result<()> {
    for node in nodes {
        let entry = open_beneath(&node.parent, &node.name, libc::O_PATH)?;
        let meta = metadata(&entry)?;
        if meta.ino() != node.inode || meta.is_dir() != node.directory {
            return Err(refused("removal entry changed"));
        }
        if unsafe {
            libc::unlinkat(
                node.parent.as_raw_fd(),
                node.name.as_ptr(),
                if node.directory {
                    libc::AT_REMOVEDIR
                } else {
                    0
                },
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        node.parent.sync_all()?;
    }
    Ok(())
}
fn remove_at(
    item: &File,
    record: &mut Record,
    validate: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if !stored(item, record)? {
        if matches!(record.action, Action::Removing | Action::Removed) {
            validate()?;
            record.action = Action::Removed;
            return write_record(item, record);
        }
        return Err(absent());
    }
    let mut nodes = Vec::new();
    let mut seen = 0;
    plan(item, CONTENT, 0, &mut seen, &mut nodes)?;
    validate()?;
    record.action = Action::Removing;
    write_record(item, record)?;
    execute(nodes)?;
    record.action = Action::Removed;
    write_record(item, record)
}
pub(crate) fn remove(id: &str) -> io::Result<serde_json::Value> {
    if !valid_id(id) {
        return Err(invalid());
    }
    let guard = crate::system_mutation::PersistentData::acquire()?;
    let data = data::open_root()?;
    let _files = hold_files(&data, true)?;
    let trash = open_private(&data, DIRECTORY)?;
    let item = open_private(&trash, &CString::new(id).unwrap())?;
    let mut record = read_record(&item)?.ok_or_else(absent)?;
    remove_at(&item, &mut record, || guard.validate())?;
    Ok(serde_json::json!({"schemaVersion":1,"id":id,"permanentlyRemoved":true}))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preflight_preserves_links_and_large_trees_and_partial_removal_is_resumable() {
        let base =
            std::env::temp_dir().join(format!("elysium-recycle-remove-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let files = File::open(&base).unwrap();
        let trash = application_data::private_child(&files, "private-trash").unwrap();
        let id = "a".repeat(64);
        let item = application_data::private_child(&trash, &id).unwrap();
        let path = base.join("private-trash").join(&id).join("content");
        fs::create_dir(&path).unwrap();
        fs::write(path.join("one"), b"one").unwrap();
        fs::write(path.join("two"), b"two").unwrap();
        fs::write(base.join("outside"), b"outside bytes stay intact").unwrap();
        std::os::unix::fs::symlink(base.join("outside"), path.join("link")).unwrap();
        let mut record = Record {
            schema_version: 1,
            original: "b3JpZ2luYWw".into(),
            inode: fs::metadata(&path).unwrap().ino(),
            kind: Kind::Directory,
            size_bytes: None,
            recycled_at_epoch_seconds: 1,
            action: Action::Recycled,
        };
        write_record(&item, &record).unwrap();
        assert!(remove_at(&item, &mut record, || Ok(())).is_err());
        assert_eq!(record.action, Action::Recycled);
        assert_eq!(fs::read(path.join("one")).unwrap(), b"one");
        fs::remove_file(path.join("link")).unwrap();
        fs::hard_link(path.join("one"), path.join("hardlink")).unwrap();
        assert!(remove_at(&item, &mut record, || Ok(())).is_err());
        assert_eq!(record.action, Action::Recycled);
        fs::remove_file(path.join("hardlink")).unwrap();
        for i in 0..513 {
            fs::write(path.join(format!("extra-{i}")), b"x").unwrap();
        }
        assert_eq!(
            remove_at(&item, &mut record, || Ok(()))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::E2BIG)
        );
        assert_eq!(record.action, Action::Recycled);
        assert_eq!(fs::read(path.join("two")).unwrap(), b"two");
        for i in 0..513 {
            fs::remove_file(path.join(format!("extra-{i}"))).unwrap();
        }
        // Simulate a restart after intent persistence and one successful unlink.
        record.action = Action::Removing;
        write_record(&item, &record).unwrap();
        fs::remove_file(path.join("one")).unwrap();
        let mut record = read_record(&item).unwrap().unwrap();
        assert_eq!(
            restore_at(&files, &item, &mut record, || Ok(()))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ECANCELED)
        );
        remove_at(&item, &mut record, || Ok(())).unwrap();
        assert_eq!(record.action, Action::Removed);
        assert!(!path.exists());
        assert!(maybe_entry(&item, CONTENT).unwrap().is_none());
        remove_at(&item, &mut record, || Ok(())).unwrap();
        assert_eq!(
            fs::read(base.join("outside")).unwrap(),
            b"outside bytes stay intact"
        );
        clean_finished(&files, &trash).unwrap();
        assert!(item_ids(&trash).unwrap().is_empty());
        fs::remove_dir_all(base).unwrap();
    }
}
