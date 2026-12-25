//! Shared next-boot policy, separate from the immutable result for this boot.
use super::*;
const RUNTIME: &str = "/tmp/elysium-boot-mode";
const DIRECTORY: &str = "system-recovery";
const POLICY: &std::ffi::CStr = c"boot-mode.json";
const STATUS: &std::ffi::CStr = c"status.json";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum BootMode {
    Normal,
    Safe,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Policy {
    schema_version: u8,
    mode: BootMode,
}
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Current {
    schema_version: u8,
    boot_id: String,
    mode: BootMode,
    issue: Option<String>,
}
pub(super) fn boot_id() -> io::Result<String> {
    let id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned();
    if !valid_boot_id(&id) {
        return Err(refused("invalid boot identity"));
    }
    Ok(id)
}
pub(super) fn valid_boot_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
pub(super) fn current_mode() -> io::Result<BootMode> {
    Ok(current()?.mode)
}

fn runtime_directory() -> io::Result<File> {
    let parent = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/tmp")?;
    let meta = parent.metadata()?;
    if meta.uid() != 0 || (meta.mode() & 0o022 != 0 && meta.mode() & libc::S_ISVTX == 0) {
        return Err(refused("untrusted temporary parent"));
    }
    application_data::private_child(&parent, "elysium-boot-mode")
}
fn open_policy_directory(root: &File) -> io::Result<Option<File>> {
    let path = Path::new(data::DATA_ROOT).join(DIRECTORY);
    let directory = match crate::package_candidate_resources::open_directory(&path) {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let meta = directory.metadata()?;
    if meta.dev() != root.metadata()?.dev() || meta.uid() != 0 || meta.mode() & 0o7777 != 0o700 {
        return Err(refused("untrusted boot policy directory"));
    }
    Ok(Some(directory))
}
fn read_policy(directory: Option<&File>) -> io::Result<BootMode> {
    let bytes = match directory {
        Some(directory) => private_state::read(directory, POLICY)?,
        None => None,
    };
    let Some(bytes) = bytes else {
        return Ok(BootMode::Normal);
    };
    let policy: Policy = serde_json::from_slice(&bytes)?;
    if policy.schema_version != 1 {
        return Err(refused("unsupported boot policy"));
    }
    Ok(policy.mode)
}
fn next_mode() -> io::Result<BootMode> {
    let root = data::open_root()?;
    read_policy(open_policy_directory(&root)?.as_ref())
}
fn read_current(directory: &File, id: &str) -> io::Result<Option<Current>> {
    let Some(bytes) = private_state::read(directory, STATUS)? else {
        return Ok(None);
    };
    let state: Current = serde_json::from_slice(&bytes)?;
    if state.schema_version != 1
        || state.boot_id != id
        || !matches!(state.issue.as_deref(), None | Some("bootPolicyUnavailable"))
        || (state.issue.is_some() && state.mode != BootMode::Safe)
    {
        return Err(refused("invalid current boot state"));
    }
    Ok(Some(state))
}
fn initialize(
    directory: &File,
    id: &str,
    policy: impl FnOnce() -> io::Result<BootMode>,
) -> io::Result<Current> {
    if let Some(current) = read_current(directory, id)? {
        return Ok(current);
    }
    let (mode, issue) = match policy() {
        Ok(mode) => (mode, None),
        Err(_) => (BootMode::Safe, Some("bootPolicyUnavailable".into())),
    };
    let state = Current {
        schema_version: 1,
        boot_id: id.into(),
        mode,
        issue,
    };
    private_state::replace(directory, STATUS, &serde_json::to_vec(&state)?)?;
    Ok(state)
}
fn current() -> io::Result<Current> {
    let directory = crate::package_candidate_resources::open_directory(Path::new(RUNTIME))?;
    if directory.metadata()?.mode() & 0o7777 != 0o700 {
        return Err(refused("untrusted boot runtime"));
    }
    read_current(&directory, &boot_id()?)?.ok_or_else(|| refused("boot mode not initialized"))
}
pub(super) fn containers_suppressed() -> io::Result<bool> {
    Ok(current_mode()? == BootMode::Safe)
}
fn select_startup_mode(
    command_line: &str,
    policy: impl FnOnce() -> io::Result<BootMode>,
) -> io::Result<BootMode> {
    let mut override_modes = command_line
        .split_ascii_whitespace()
        .filter_map(|word| word.strip_prefix("elysium.boot="));
    match (override_modes.next(), override_modes.next()) {
        (None, None) => policy(),
        (Some("safe"), None) => Ok(BootMode::Safe),
        _ => Err(refused("invalid physical boot selection")),
    }
}
pub fn initialize_boot_mode() -> io::Result<serde_json::Value> {
    let guard = crate::system_mutation::Exclusive::acquire()?;
    let directory = runtime_directory()?;
    guard.validate()?;
    initialize(&directory, &boot_id()?, || {
        select_startup_mode(&fs::read_to_string("/proc/cmdline")?, next_mode)
    })?;
    boot_mode_snapshot()
}
pub fn boot_mode_snapshot() -> io::Result<serde_json::Value> {
    let current = current()?;
    let next = next_mode().ok();
    let issue = if next.is_none() {
        Some("bootPolicyUnavailable")
    } else {
        current.issue.as_deref()
    };
    Ok(
        serde_json::json!({"schemaVersion":1,"currentMode":current.mode,"nextMode":next,"restartRequired":next.map(|mode| mode != current.mode),"optionalContainersSuppressed":current.mode == BootMode::Safe,"issue":issue}),
    )
}
pub fn set_next_boot_mode(mode: BootMode) -> io::Result<serde_json::Value> {
    let guard = crate::system_mutation::Exclusive::acquire()?;
    current()?;
    let root = data::open_root()?;
    let directory = application_data::private_child(&root, DIRECTORY)?;
    guard.validate()?;
    private_state::replace(
        &directory,
        POLICY,
        &serde_json::to_vec(&Policy {
            schema_version: 1,
            mode,
        })?,
    )?;
    boot_mode_snapshot()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn physical_safe_mode_overrides_only_this_boot() {
        assert_eq!(
            select_startup_mode("elysium.slot=B", || Ok(BootMode::Normal)).unwrap(),
            BootMode::Normal
        );
        assert_eq!(
            select_startup_mode("elysium.slot=B elysium.boot=safe", || panic!(
                "safe console should not require Data"
            ))
            .unwrap(),
            BootMode::Safe
        );
        assert!(
            select_startup_mode("elysium.boot=safe elysium.boot=normal", || Ok(
                BootMode::Normal
            ))
            .is_err()
        );
    }
    #[test]
    fn boot_selection_is_stable_until_restart_and_invalid_policy_suppresses_workloads() {
        let path = std::env::temp_dir().join(format!("elysium-boot-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let directory = File::open(&path).unwrap();
        assert_eq!(read_policy(Some(&directory)).unwrap(), BootMode::Normal);
        private_state::replace(&directory, POLICY, br#"{"schemaVersion":1,"mode":"safe"}"#)
            .unwrap();
        let state = initialize(&directory, "boot-one", || read_policy(Some(&directory))).unwrap();
        assert_eq!(state.mode, BootMode::Safe);
        private_state::replace(
            &directory,
            POLICY,
            br#"{"schemaVersion":1,"mode":"normal"}"#,
        )
        .unwrap();
        assert_eq!(read_policy(Some(&directory)).unwrap(), BootMode::Normal);
        assert_eq!(
            initialize(&directory, "boot-one", || panic!(
                "must not re-read next policy"
            ))
            .unwrap()
            .mode,
            BootMode::Safe
        );
        assert!(read_current(&directory, "another-boot").is_err());
        fs::remove_file(path.join("status.json")).unwrap();
        private_state::replace(
            &directory,
            POLICY,
            br#"{"schemaVersion":2,"mode":"normal"}"#,
        )
        .unwrap();
        let state = initialize(&directory, "boot-two", || read_policy(Some(&directory))).unwrap();
        assert_eq!(state.mode, BootMode::Safe);
        assert_eq!(state.issue.as_deref(), Some("bootPolicyUnavailable"));
        for bytes in [
            br#"{"schemaVersion":1,"mode":"normal","extra":true}"#.as_slice(),
            br#"{"schemaVersion":1,"mode":"safe","mode":"normal"}"#,
            b"broken",
        ] {
            private_state::replace(&directory, POLICY, bytes).unwrap();
            assert!(read_policy(Some(&directory)).is_err());
        }
        fs::remove_file(path.join("boot-mode.json")).unwrap();
        fs::write(path.join("outside"), b"preserve").unwrap();
        std::os::unix::fs::symlink("outside", path.join("boot-mode.json")).unwrap();
        assert!(read_policy(Some(&directory)).is_err());
        assert!(private_state::replace(&directory, POLICY, b"bad").is_err());
        assert_eq!(fs::read(path.join("outside")).unwrap(), b"preserve");
        fs::remove_dir_all(path).unwrap();
    }
}
