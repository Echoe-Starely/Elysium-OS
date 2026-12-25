// Independent kernel memcg evidence for the disposable baseline-bound OOM hook.
// Never changes a limit, kills a process, or grants package execution authority.
use super::*;
use elysiumd::package_transaction::WorkloadBinding;
use std::{collections::BTreeMap, fs::File};

pub(super) fn counters(text: &str) -> io::Result<BTreeMap<String, u64>> {
    let mut values = BTreeMap::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let key = words
            .next()
            .ok_or_else(|| io::Error::other("missing memory event name"))?;
        let value = words
            .next()
            .ok_or_else(|| io::Error::other("missing memory event value"))?;
        if words.next().is_some()
            || values
                .insert(key.to_owned(), value.parse().map_err(io::Error::other)?)
                .is_some()
        {
            return Err(io::Error::other("duplicate or invalid memory event"));
        }
    }
    Ok(values)
}

pub fn capture(binding: &WorkloadBinding, plan: &Plan) -> io::Result<Value> {
    guard()?;
    binding.validate(plan).map_err(io::Error::other)?;
    assert_eq!(
        binding.boot_id,
        fs::read_to_string("/proc/sys/kernel/random/boot_id")?.trim()
    );
    let root = std::path::PathBuf::from(format!(
        "/sys/fs/cgroup/elysium-packages/run-{}",
        binding.run_id
    ));
    let meta = fs::symlink_metadata(&root)?;
    assert!(meta.is_dir());
    assert_eq!(
        (meta.dev(), meta.ino()),
        (binding.cgroup_device, binding.cgroup_inode)
    );
    let run_maximum = fs::read_to_string(root.join("memory.max"))?;
    assert_eq!(run_maximum.trim(), "536870912");
    let meminfo = fs::read_to_string("/proc/meminfo")?;
    let total_kib = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse::<u64>()
        .map_err(io::Error::other)?;
    assert!(total_kib >= 1024 * 1024);
    let payload = root.join("payload");
    let maximum = fs::read_to_string(payload.join("memory.max"))?;
    let swap = fs::read_to_string(payload.join("memory.swap.max"))?;
    let group = fs::read_to_string(payload.join("memory.oom.group"))?;
    assert_eq!(maximum.trim(), "268435456");
    assert_eq!(swap.trim(), "0");
    assert_eq!(group.trim(), "1");
    let raw = fs::read_to_string(payload.join("memory.events"))?;
    let events = counters(&raw)?;
    let run_raw = fs::read_to_string(root.join("memory.events"))?;
    let run_events = counters(&run_raw)?;
    let cgroup_raw = fs::read_to_string(payload.join("cgroup.events"))?;
    let cgroup_events = counters(&cgroup_raw)?;
    let peak = fs::read_to_string(payload.join("memory.peak"))?
        .trim()
        .parse::<u64>()
        .map_err(io::Error::other)?;
    let mut observed = json!({"status":"OBSERVED","scope":"originalStoppedPayloadMemoryEventsOnly",
        "planSha256":plan.digest(),"workload":binding,"rootDevice":meta.dev(),"rootInode":meta.ino(),
        "memoryMax":maximum.trim(),"runMemoryMax":run_maximum.trim(),"guestMemTotalKiB":total_kib,"swapMax":swap.trim(),"oomGroup":group.trim(),
        "memoryEventsRaw":raw,"memoryEvents":events,"memoryPeakBytes":peak,
        "runMemoryEventsRaw":run_raw,"runMemoryEvents":run_events,
        "cgroupEventsRaw":cgroup_raw,"cgroupEvents":cgroup_events,
        "limitsModified":false,"signalInjected":false,"canExecute":false});
    save("memory-oom-observed.json", &observed)?;
    assert!(events.get("oom").copied().unwrap_or(0) > 0);
    assert!(events.get("oom_kill").copied().unwrap_or(0) > 0);
    assert_eq!(cgroup_events.get("populated"), Some(&0));
    observed["status"] = json!("PASS");
    save("memory-oom-observed.json", &observed)?;
    Ok(observed)
}

pub fn verify_retained(seed: &Value) -> io::Result<Value> {
    guard()?;
    let plan = seed["planSha256"].as_str().unwrap();
    assert!(
        plan.len() == 64
            && plan
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    let p = paths();
    let store = elysiumd::package_transaction_store::Store::open(&p[0].join(format!("tx-{plan}")))?;
    let record = store.latest();
    assert_eq!(record.plan.digest(), plan);
    assert_eq!(record.state, State::RecoveryRequired);
    assert_eq!(
        serde_json::to_value(&record.workload)?,
        seed["record"]["workload"]
    );
    let mut registry = Registry::open_candidate(&p[4], &p[5])?;
    let mut namespace = Namespace::enter()?;
    let observed = registry.with_candidate_plan(plan, |image| {
        namespace.with_candidate_mount(image, &p[6], true, |root, mount| {
            assert_eq!(File::options().write(true).open(root.join("etc/apk/world")).err().and_then(|e|e.raw_os_error()), Some(libc::EROFS));
            let tree = package_candidate_tree::observe(root, plan.to_owned()).map_err(io::Error::other)?;
            assert_eq!(serde_json::to_value(&tree)?, seed["candidate"]["tree"]);
            assert_eq!(fs::read(root.join("tmp/configured-hook-marker"))?, b"configured-post-commit-failure\n");
            assert_eq!(fs::read(root.join("sbin/rpcd"))?, b"#!/bin/sh\nexit 47\n");
            let body=fs::read(root.join("etc/apk/commit_hooks.d/elysium-disposable-service-fault"))?;
            assert_eq!(format!("{:x}",Sha256::digest(body)),seed["candidate"]["sourceHookSha256"]);
            for name in ["candidate-report.json","apk-outcome.json","apk-stderr.log"] {assert!(!root.join("tmp").join(name).exists());}
            let name=std::ffi::CString::new(root.as_os_str().as_encoded_bytes()).unwrap();
            let mut stat:libc::statvfs=unsafe{std::mem::zeroed()};
            if unsafe{libc::statvfs(name.as_ptr(),&mut stat)}!=0{return Err(io::Error::last_os_error())}
            assert_ne!(stat.f_flag&libc::ST_RDONLY,0);
            Ok(json!({"readonly":true,"writeRejected":true,"writeErrno":libc::EROFS,"tree":tree,
                "sourceHookSha256":seed["candidate"]["sourceHookSha256"],"markerVerified":true,
                "serviceBinaryDamaged":true,"candidateReportsAbsent":true,"workload":record.workload,
                "recordState":record.state,"mount":mount,"canExecute":false}))
        })
    })?;
    drop(registry);
    drop(store);
    detached()?;
    assert!(fs::read_dir(&p[6])?.next().is_none());
    Ok(observed)
}
