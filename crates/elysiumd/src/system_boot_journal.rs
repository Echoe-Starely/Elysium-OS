//! Records the last observed boot milestones for the current and preceding boot.
use super::*;
use std::time::{Duration, Instant};

const FOLDER: &str = "boot-diagnostics";
const RECORD: &std::ffi::CStr = c"history.json";
const DEADLINE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
enum Milestone {
    #[serde(rename = "dataReady")]
    Data,
    #[serde(rename = "networkReady")]
    Network,
    #[serde(rename = "managementReady")]
    Management,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BootRecord {
    boot_id: String,
    slot: crate::system_update::Slot,
    mode: BootMode,
    milestone: Milestone,
    deadline_reached: bool,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct History {
    schema_version: u8,
    current: BootRecord,
    previous: Option<BootRecord>,
}
fn history_at(directory: &File) -> io::Result<Option<History>> {
    let Some(bytes) = private_state::read(directory, RECORD)? else {
        return Ok(None);
    };
    let history: History = serde_json::from_slice(&bytes)?;
    if history.schema_version != 1
        || !valid_record(&history.current)
        || history
            .previous
            .as_ref()
            .is_some_and(|old| !valid_record(old) || old.boot_id == history.current.boot_id)
    {
        return Err(refused("boot history is invalid"));
    }
    Ok(Some(history))
}
fn valid_record(record: &BootRecord) -> bool {
    boot_mode::valid_boot_id(&record.boot_id)
        && !(record.deadline_reached && record.milestone == Milestone::Management)
}
fn next_record(previous: Option<History>, record: BootRecord) -> (History, bool) {
    if let Some(mut history) = previous {
        if history.current.boot_id == record.boot_id {
            let milestone = history.current.milestone.max(record.milestone);
            let reached = milestone != Milestone::Management
                && (history.current.deadline_reached || record.deadline_reached);
            let changed = milestone != history.current.milestone
                || reached != history.current.deadline_reached;
            history.current.milestone = milestone;
            history.current.deadline_reached = reached;
            return (history, changed);
        }
        return (
            History {
                schema_version: 1,
                current: record,
                previous: Some(history.current),
            },
            true,
        );
    }
    (
        History {
            schema_version: 1,
            current: record,
            previous: None,
        },
        true,
    )
}
fn identity() -> io::Result<BootRecord> {
    let layout: Layout = json_file(Path::new("/etc/elysium/ab-layout.json"))?;
    let slot = slot_from_cmdline(&fs::read_to_string("/proc/cmdline")?, &layout)?;
    Ok(BootRecord {
        boot_id: boot_mode::boot_id()?,
        slot: crate::system_update::Slot::parse(&slot)
            .ok_or_else(|| refused("invalid startup slot"))?,
        mode: boot_mode::current_mode()?,
        milestone: Milestone::Data,
        deadline_reached: false,
    })
}
fn store(record: &BootRecord) -> io::Result<()> {
    let lock = crate::system_mutation::Exclusive::acquire()?;
    let root = data::open_root()?;
    let directory = match open_history_directory(&root) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            application_data::private_child(&root, FOLDER)?
        }
        Err(error) => return Err(error),
    };
    let (history, changed) = next_record(history_at(&directory)?, record.clone());
    lock.validate()?;
    if changed {
        private_state::replace_recoverable(
            &directory,
            RECORD,
            c"history.incoming",
            &serde_json::to_vec(&history)?,
        )?;
    }
    Ok(())
}
pub fn initialize_boot_journal() -> io::Result<()> {
    store(&identity()?)
}
pub fn observe_boot_journal() -> io::Result<()> {
    let mut record = identity()?;
    let until = Instant::now() + DEADLINE;
    let mut stored = None;
    while Instant::now() < until {
        if let Ok(lan) = boot::lan_services_ready() {
            record.milestone = record.milestone.max(Milestone::Network);
            if boot::api_ready(lan, true).is_ok() {
                record.milestone = Milestone::Management;
            }
        }
        if stored != Some(record.milestone) && store(&record).is_ok() {
            stored = Some(record.milestone);
            if record.milestone == Milestone::Management {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    record.deadline_reached = record.milestone != Milestone::Management;
    store(&record)
}
fn open_history_directory(root: &File) -> io::Result<File> {
    let directory = crate::package_candidate_resources::open_directory(
        &Path::new(data::DATA_ROOT).join(FOLDER),
    )?;
    let meta = directory.metadata()?;
    if meta.dev() != root.metadata()?.dev() || meta.uid() != 0 || meta.mode() & 0o7777 != 0o700 {
        return Err(refused("untrusted boot diagnostics directory"));
    }
    Ok(directory)
}
pub fn boot_journal_snapshot() -> io::Result<serde_json::Value> {
    let root = data::open_root()?;
    let directory = open_history_directory(&root)?;
    let history =
        history_at(&directory)?.ok_or_else(|| refused("no boot diagnostics are available"))?;
    if history.current.boot_id != boot_mode::boot_id()? {
        return Err(refused("current boot has not started recording"));
    }
    let summary = |record: &BootRecord| {
        serde_json::json!({
            "slot": record.slot, "mode": record.mode, "milestone": record.milestone,
            "deadlineReached": record.deadline_reached
        })
    };
    Ok(
        serde_json::json!({"schemaVersion":1,"current":summary(&history.current),"previous":history.previous.as_ref().map(summary)}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(id: &str, milestone: Milestone, deadline_reached: bool) -> BootRecord {
        BootRecord {
            boot_id: id.into(),
            slot: crate::system_update::Slot::A,
            mode: BootMode::Normal,
            milestone,
            deadline_reached,
        }
    }
    #[test]
    fn repeated_startup_never_erases_previous_or_regresses_a_milestone() {
        let (history, _) = next_record(None, record("first", Milestone::Management, false));
        let (history, _) = next_record(Some(history), record("second", Milestone::Network, false));
        let (history, changed) =
            next_record(Some(history), record("second", Milestone::Data, false));
        assert!(!changed);
        assert_eq!(history.current.milestone, Milestone::Network);
        assert_eq!(history.previous.as_ref().unwrap().boot_id, "first");
        let (history, _) = next_record(Some(history), record("third", Milestone::Data, false));
        assert_eq!(history.previous.as_ref().unwrap().boot_id, "second");
        assert_eq!(
            history.previous.as_ref().unwrap().milestone,
            Milestone::Network
        );
        let (history, _) = next_record(Some(history), record("third", Milestone::Network, true));
        assert!(history.current.deadline_reached);
        let (history, _) =
            next_record(Some(history), record("third", Milestone::Management, false));
        assert!(!history.current.deadline_reached);
    }
}
