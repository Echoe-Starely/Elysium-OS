//! Mount the installed GPT Data partition independently of either system root.
use super::*;
use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;

pub(super) const DATA_ROOT: &str = "/mnt/elysium-data";
const DATA_FLAGS: libc::c_ulong = libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC;

pub(super) fn open_root() -> io::Result<File> {
    let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
    if layout.partition_names().is_err()
    {
        return Err(refused("unexpected installed data layout"));
    }
    let active = slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?, &layout)?;
    let inventory = fs::read_to_string("/proc/self/mountinfo")?;
    let mounts = mounted_devices(&inventory)?;
    let (paths, _) = partition_paths(&layout, &active, &mounts)?;
    let device = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&paths["data"])?;
    validate_mount(Path::new(DATA_ROOT), &device, &device_key(&device)?)?;
    let root = crate::package_candidate_resources::open_directory(Path::new(DATA_ROOT))?;
    if root.metadata()?.dev() != device.metadata()?.rdev() {
        return Err(refused("opened data root device differs"));
    }
    Ok(root)
}

pub fn mount_data_volume() -> io::Result<serde_json::Value> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(refused("mounting installed data requires local root"));
    }
    let layout_path = Path::new("/etc/elysium/ab-layout.json");
    if !layout_path.try_exists()? {
        return Ok(serde_json::json!({"status":"UNAVAILABLE"}));
    }
    let layout: Layout = json_file(layout_path)?;
    if layout.partition_names().is_err()
    {
        return Err(refused("unexpected installed data layout"));
    }
    let _guard = crate::system_mutation::Exclusive::acquire()?;
    let active = slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?, &layout)?;
    let mounts = mounted_devices(&fs::read_to_string("/proc/self/mountinfo")?)?;
    let (partitions, _) = partition_paths(&layout, &active, &mounts)?;
    let data = &partitions["data"];
    let device = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(data)?;
    let key = device_key(&device)?;
    let target = Path::new(DATA_ROOT);
    let already_mounted = validated_mount_state(
        &fs::read_to_string("/proc/self/mountinfo")?,
        &key,
        DATA_ROOT,
    )?;
    if !already_mounted {
        ensure_directory(target)?;
        if target.read_dir()?.next().is_some() {
            return Err(refused("data mount point contains files"));
        }
        let source = CString::new(data.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
        let target_name = CString::new(DATA_ROOT).unwrap();
        if unsafe {
            libc::mount(
                source.as_ptr(),
                target_name.as_ptr(),
                c"ext4".as_ptr(),
                DATA_FLAGS,
                std::ptr::null(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    let result = validate_mount(target, &device, &key).and_then(|()| {
        ensure_directory(&target.join("system-update"))?;
        let spool = target.join("system-update");
        if fs::symlink_metadata(&spool)?.mode() & 0o7777 != 0o700 {
            return Err(refused("system update storage must be private"));
        }
        Ok(serde_json::json!({"status":"MOUNTED","alreadyMounted":already_mounted}))
    });
    if result.is_err() && !already_mounted {
        let target_name = CString::new(DATA_ROOT).unwrap();
        unsafe { libc::umount2(target_name.as_ptr(), 0) };
    }
    result
}

pub(super) fn validate_mount(target: &Path, device: &File, key: &str) -> io::Result<()> {
    let inventory = fs::read_to_string("/proc/self/mountinfo")?;
    let root = fs::symlink_metadata(target)?;
    if !validated_mount_state(&inventory, key, DATA_ROOT)?
        || !root.is_dir()
        || root.uid() != 0
        || root.mode() & 0o022 != 0
        || root.dev() != device.metadata()?.rdev()
    {
        return Err(refused("mounted data identity differs"));
    }
    let target = CString::new(DATA_ROOT).unwrap();
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(target.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let flags = unsafe { stat.assume_init() }.f_flag;
    if flags & DATA_FLAGS != DATA_FLAGS || flags & libc::ST_RDONLY != 0 {
        return Err(refused("data mount flags differ"));
    }
    Ok(())
}

// Docker makes exactly this self-bind shared for its private mount propagation.
// Check the source subtree as well as the target; an arbitrary Data alias is
// still refused. Container namespaces are not inspected or trusted here.
fn validated_mount_state(text: &str, device: &str, target: &str) -> io::Result<bool> {
    let mut mounts = mounted_devices(text)?;
    let graph = format!("{target}/applications/elysium.system/containers");
    let mut graph_mounts = 0;
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields[2] != device {
            continue;
        }
        if fields[4] == target && fields[3] != "/" {
            return Err(refused("data root is a mounted subtree"));
        }
        if fields[4] != graph {
            continue;
        }
        let separator = fields.iter().position(|field| *field == "-");
        let flags: BTreeSet<_> = fields[5].split(',').collect();
        if fields[3] != "/applications/elysium.system/containers"
            || !["rw", "nosuid", "nodev", "noexec"]
                .iter()
                .all(|flag| flags.contains(flag))
            || separator.and_then(|index| fields.get(index + 1)) != Some(&"ext4")
        {
            return Err(refused("unexpected container data mount"));
        }
        graph_mounts += 1;
        if graph_mounts > 1 {
            return Err(refused("duplicate container data mounts"));
        }
    }
    if graph_mounts == 1 {
        mounts
            .get_mut(device)
            .unwrap()
            .retain(|path| path != &graph);
    }
    let present = data_mount_state(&mounts, device, target)?;
    if graph_mounts != 0 && !present {
        return Err(refused("container data mounted without the data root"));
    }
    Ok(present)
}

fn data_mount_state(
    mounts: &BTreeMap<String, Vec<String>>,
    expected_device: &str,
    expected_target: &str,
) -> io::Result<bool> {
    let mut found = false;
    for (device, paths) in mounts {
        for path in paths {
            if path == expected_target {
                if device != expected_device || found {
                    return Err(refused("unexpected device at the data mount point"));
                }
                found = true;
            } else if device == expected_device {
                return Err(refused("data device is already mounted at another path"));
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_protected_docker_self_mount_is_accepted() {
        let primary =
            "23 14 254:4 / /mnt/elysium-data rw,nosuid,nodev,noexec,relatime - ext4 /dev/vda4 rw\n";
        let graph = "26 23 254:4 /applications/elysium.system/containers /mnt/elysium-data/applications/elysium.system/containers rw,nosuid,nodev,noexec,relatime shared:1 - ext4 /dev/vda4 rw\n";
        let valid = format!("{primary}{graph}");
        assert!(validated_mount_state(&valid, "254:4", DATA_ROOT).unwrap());
        for invalid in [
            graph.to_owned(),
            format!("{valid}{graph}"),
            valid.replace("254:4 / /mnt", "254:4 /subtree /mnt"),
            valid.replace("254:4 /applications/", "254:4 /other/"),
            valid.replace(
                "containers rw,nosuid,nodev,noexec",
                "containers rw,nosuid,nodev",
            ),
            valid.replace("containers rw,nosuid", "containers ro,nosuid"),
            valid.replace("containers rw,", "containers/alias rw,"),
            format!("{valid}27 23 254:4 / /elsewhere rw - ext4 /dev/vda4 rw\n"),
        ] {
            assert!(
                validated_mount_state(&invalid, "254:4", DATA_ROOT).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn data_mount_refuses_aliases_and_foreign_mounts() {
        let state = |entries: &[(&str, &[&str])]| {
            let mounts = entries
                .iter()
                .map(|(device, paths)| {
                    (
                        (*device).to_owned(),
                        paths.iter().map(|path| (*path).to_owned()).collect(),
                    )
                })
                .collect();
            data_mount_state(&mounts, "254:4", DATA_ROOT)
        };
        assert!(!state(&[]).unwrap());
        assert!(state(&[("254:4", &[DATA_ROOT])]).unwrap());
        assert!(state(&[("254:3", &[DATA_ROOT])]).is_err());
        assert!(state(&[("254:4", &[DATA_ROOT, "/elsewhere"])]).is_err());
        assert!(state(&[("254:4", &[DATA_ROOT, DATA_ROOT])]).is_err());
    }
}
