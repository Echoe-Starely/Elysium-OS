// Disposable actual preparing-process hierarchy, before original Applying.
// This exercises Runtime capture, never package execution or a synthesized permit.
use super::*;
use std::io::{Seek, SeekFrom};
const PRESSURE: usize = 64 * 1024 * 1024;
const CAPACITY: u64 = 128 * 1024 * 1024;
pub(super) fn source(args: &[String]) -> io::Result<()> {
    assert_eq!(args.len(), 4);
    let plan = &args[2];
    let expected = &args[3];
    let mut source = File::open("/proc/self/exe")?;
    let bytes = source.metadata()?.len();
    assert!((64..=8388608).contains(&bytes));
    source.seek(SeekFrom::Start(7))?;
    let before = fs::read_dir("/proc/self/fd")?.count();
    let result = elysiumd::package_candidate_runtime::Runtime::capture(&source, expected, plan);
    let (captured, errno) = match result {
        Ok(runtime) => {
            drop(runtime);
            (true, None)
        }
        Err(error) => (false, error.raw_os_error()),
    };
    assert_eq!(source.stream_position()?, 7);
    assert_eq!(fs::read_dir("/proc/self/fd")?.count(), before);
    let membership = fs::read_to_string("/proc/self/cgroup")?;
    println!(
        "{}",
        json!({"scope":"actualPreparationRuntimeCaptureOnly","captured":captured,"errno":errno,
        "planSha256":plan,"sourceSha256":expected,"sourceBytes":bytes,"pid":std::process::id(),
        "membership":membership.trim(),"sourceOffsetUnchanged":true,"handlesUnchanged":true,"canExecute":false})
    );
    Ok(())
}
fn probe(group: &File, plan: &str, expected: &str) -> io::Result<Value> {
    let member = control(group, c"cgroup.procs", true)?;
    let mut command = Command::new("/proc/self/exe");
    command.args(["resource-limits-preparation-source", plan, expected]);
    unsafe {
        command.pre_exec(move || {
            let n = libc::write(member.as_raw_fd(), b"0".as_ptr().cast(), 1);
            if n == 1 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        });
    }
    let output = command.output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).map_err(io::Error::other)
}
pub(super) fn capture(id: &str, journal: &Path) -> io::Result<Value> {
    let original = fs::read(journal.join("002.json"))?;
    let envelope: Value = serde_json::from_slice(&original)?;
    assert_eq!(envelope["record"]["state"], "prepared");
    assert!(!journal.join("003.json").exists());
    let group_name = format!("elysium-preparation-qa-{}", std::process::id());
    let group = Path::new("/sys/fs/cgroup").join(&group_name);
    let pressure_path = group.join("pressure");
    let source_path = group.join("source");
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&group)?;
    fs::write(group.join("memory.max"), CAPACITY.to_string())?;
    fs::write(group.join("memory.swap.max"), b"0")?;
    fs::write(group.join("cgroup.subtree_control"), b"+memory")?;
    for p in [&pressure_path, &source_path] {
        fs::DirBuilder::new().mode(0o700).create(p)?;
    }
    let parent = File::open(&group)?;
    let pressure_group = File::open(&pressure_path)?;
    let source_group = File::open(&source_path)?;
    let helper = fs::read("/proc/self/exe")?;
    let expected = digest(&helper);
    let source_bytes = helper.len() as u64;
    drop(helper);
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
    let required = 64 * 1024 * 1024 + 2 * source_bytes.div_ceil(page) * page + 8192u64.div_ceil(page) * page;
    let mut pressure = pressure_child_kind(
        &pressure_group,
        "resource-limits-preparation-pressure",
        PRESSURE,
    )?;
    let current = read_control(&parent, c"memory.current")?
        .parse::<u64>()
        .map_err(io::Error::other)?;
    assert!(current >= PRESSURE as u64 && current < CAPACITY && CAPACITY - current < required);
    assert_eq!(read_control(&parent, c"memory.max")?, CAPACITY.to_string());
    assert_eq!(read_control(&source_group, c"memory.max")?, "max");
    let refused = probe(&source_group, &id[3..], &expected)?;
    let mut progress = json!({"status":"OBSERVED","scope":"preApplyingOriginalRuntimeMemoryOnly","planId":id,
        "groupName":group_name,"parentMemoryMax":CAPACITY,"leafMemoryMax":"max","pressureBytes":PRESSURE,
        "observedCurrentBytes":current,"requiredFutureBytes":required,"sourceBytes":source_bytes,"sourceSha256":expected,
        "pageBytes":page,"refused":refused,"originalPreparedSha256":digest(&original),"canExecute":false});
    save("preparation-runtime-memory-observed.json", &progress)?;
    assert_eq!(refused["captured"], false);
    assert_eq!(refused["errno"], libc::ENOMEM);
    assert_eq!(refused["membership"], format!("0::/{group_name}/source"));
    assert_eq!(fs::read(journal.join("002.json"))?, original);
    assert!(!journal.join("003.json").exists());
    drop(pressure.stdin.take());
    assert!(pressure.wait()?.success());
    let accepted = probe(&source_group, &id[3..], &expected)?;
    assert_eq!(accepted["captured"], true);
    assert!(accepted["errno"].is_null());
    assert_eq!(accepted["membership"], refused["membership"]);
    assert_eq!(accepted["sourceSha256"], refused["sourceSha256"]);
    assert_eq!(accepted["sourceBytes"], source_bytes);
    let events = read_control(&parent, c"memory.events")?;
    assert!(events.lines().any(|l| l == "oom 0") && events.lines().any(|l| l == "oom_kill 0"));
    assert_eq!(fs::read(journal.join("002.json"))?, original);
    assert!(!journal.join("003.json").exists());
    drop(source_group);
    drop(pressure_group);
    drop(parent);
    fs::remove_dir(&source_path)?;
    fs::remove_dir(&pressure_path)?;
    fs::remove_dir(&group)?;
    progress["status"] = json!("PASS");
    progress["accepted"] = accepted;
    progress["memoryEventsRaw"] = events.into();
    progress["originalPreparedUnmodified"] = true.into();
    progress["applyingNotCreated"] = true.into();
    progress["pressureExitedAndReaped"] = true.into();
    progress["temporaryGroupsRemoved"] = true.into();
    progress["groupLimitsConfiguredByQaOnly"] = true.into();
    progress["productLimitsModified"] = false.into();
    progress["packageMutation"] = false.into();
    save("preparation-runtime-memory.json", &progress)?;
    Ok(progress)
}
