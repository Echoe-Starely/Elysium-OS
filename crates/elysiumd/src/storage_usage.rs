//! Best-effort file/recycle attribution with fixed traversal and time budgets.
#[path = "storage_categories.rs"]
pub(crate) mod categories;
use super::*;
use std::{
    collections::{BTreeSet, HashSet},
    os::unix::ffi::OsStrExt,
    time::{Duration, Instant},
};
const MAX_SAFE_BYTES: u64 = 9_007_199_254_740_991;
#[derive(Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct Domain {
    logical_bytes: u64,
    allocated_bytes: u64,
    regular_files: u64,
    directories: u64,
    skipped_entries: u64,
    shared_files: u64,
    deduplicated_entries: u64,
}
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Report {
    pub(crate) complete: bool,
    pool: serde_json::Value,
    user_files: Domain,
    recycle: Domain,
    scanned_entries: u64,
    limit_reasons: Vec<&'static str>,
    recycle_includes_metadata: bool,
    transactional_snapshot: bool,
}
#[derive(Clone, Copy)]
struct Limits {
    entries: u64,
    depth: usize,
    time: Duration,
}
const LIMITS: Limits = Limits {
    entries: 16384,
    depth: 32,
    time: Duration::from_secs(2),
};
struct Budget {
    start: Instant,
    limits: Limits,
    scanned: u64,
    seen: HashSet<(u64, u64)>,
    reasons: BTreeSet<&'static str>,
    stop: bool,
}
impl Budget {
    fn new(limits: Limits) -> Self {
        Self {
            start: Instant::now(),
            limits,
            scanned: 0,
            seen: HashSet::new(),
            reasons: BTreeSet::new(),
            stop: false,
        }
    }
    fn reason(&mut self, value: &'static str) {
        self.reasons.insert(value);
    }
    fn enter(&mut self, depth: usize) -> bool {
        if self.stop {
            return false;
        }
        if self.scanned >= self.limits.entries {
            self.reason("entryLimit");
            self.stop = true;
            return false;
        }
        if self.start.elapsed() >= self.limits.time {
            self.reason("timeLimit");
            self.stop = true;
            return false;
        }
        self.scanned += 1;
        if depth > self.limits.depth {
            self.reason("depthLimit");
            return false;
        }
        if self.scanned.is_multiple_of(128) {
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }
    fn add(&mut self, target: &mut u64, amount: u64) -> bool {
        if let Some(value) = target
            .checked_add(amount)
            .filter(|value| *value <= MAX_SAFE_BYTES)
        {
            *target = value;
            true
        } else {
            self.reason("accountingLimit");
            self.stop = true;
            false
        }
    }
}
fn skip(domain: &mut Domain, budget: &mut Budget, reason: &'static str) {
    domain.skipped_entries += 1;
    budget.reason(reason);
}
fn walk(handle: &File, depth: usize, root: bool, domain: &mut Domain, budget: &mut Budget) {
    let Ok(meta) = handle.metadata() else {
        skip(domain, budget, "entryUnavailable");
        return;
    };
    if !(meta.is_file() || meta.is_dir()) {
        skip(domain, budget, "unsupportedEntry");
        return;
    }
    if meta.is_file() {
        if !budget.add(&mut domain.logical_bytes, meta.len()) {
            return;
        }
        domain.regular_files += 1;
        if meta.nlink() > 1 {
            domain.shared_files += 1;
        }
    } else if !root {
        domain.directories += 1;
    }
    if !budget.seen.insert((meta.dev(), meta.ino())) {
        domain.deduplicated_entries += 1;
        return;
    }
    let Some(allocated) = meta.blocks().checked_mul(512) else {
        budget.reason("accountingLimit");
        budget.stop = true;
        return;
    };
    if !budget.add(&mut domain.allocated_bytes, allocated) {
        return;
    }
    if !meta.is_dir() {
        return;
    }
    // Reopen only a descriptor already identified as a directory; never a named link.
    let Ok(directory) = File::open(format!("/proc/self/fd/{}", handle.as_raw_fd())) else {
        skip(domain, budget, "entryUnavailable");
        return;
    };
    let Ok(current) = directory.metadata() else {
        skip(domain, budget, "entryUnavailable");
        return;
    };
    if (current.dev(), current.ino()) != (meta.dev(), meta.ino()) {
        skip(domain, budget, "changedEntry");
        return;
    }
    let Ok(children) = fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd())) else {
        skip(domain, budget, "entryUnavailable");
        return;
    };
    for child in children {
        if !budget.enter(depth + 1) {
            if budget.stop {
                break;
            }
            continue;
        }
        let Ok(child) = child else {
            skip(domain, budget, "entryUnavailable");
            continue;
        };
        let Ok(name) = CString::new(child.file_name().as_bytes()) else {
            skip(domain, budget, "unsupportedEntry");
            continue;
        };
        match super::storage_files::open_beneath(&directory, &name, libc::O_PATH) {
            Ok(child) => walk(&child, depth + 1, false, domain, budget),
            Err(error) => {
                skip(
                    domain,
                    budget,
                    if matches!(error.raw_os_error(), Some(libc::ELOOP | libc::EXDEV)) {
                        "unsupportedEntry"
                    } else {
                        "changedEntry"
                    },
                );
            }
        }
    }
    if let Ok(after) = directory.metadata() {
        if (
            current.mtime(),
            current.mtime_nsec(),
            current.ctime(),
            current.ctime_nsec(),
            current.len(),
        ) != (
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
            after.len(),
        ) {
            budget.reason("changedEntry");
        }
    } else {
        budget.reason("entryUnavailable");
    }
}
fn recycle_root(data: &File) -> io::Result<Option<File>> {
    let directory = match super::storage_files::open_beneath(
        data,
        c"file-recycle",
        libc::O_RDONLY | libc::O_DIRECTORY,
    ) {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let meta = directory.metadata()?;
    if meta.uid() != 0 || meta.mode() & 0o7777 != 0o700 {
        return Err(refused("recycle area unavailable"));
    }
    Ok(Some(directory))
}
fn collect_at(data: &File, limits: Limits) -> io::Result<Report> {
    let pool = application_data::storage_pool_snapshot_at(data)?;
    let files =
        super::storage_files::open_user_root(data).map_err(|_| refused("file area unavailable"))?;
    let recycle = recycle_root(data)?;
    let mut budget = Budget::new(limits);
    let mut user_files = Domain::default();
    let mut recycled = Domain::default();
    if let Some(files) = files
        && budget.enter(0)
    {
        walk(&files, 0, true, &mut user_files, &mut budget);
    }
    if let Some(recycle) = recycle
        && budget.enter(0)
    {
        walk(&recycle, 0, true, &mut recycled, &mut budget);
    }
    Ok(Report {
        complete: budget.reasons.is_empty(),
        pool,
        user_files,
        recycle: recycled,
        scanned_entries: budget.scanned,
        limit_reasons: budget.reasons.into_iter().collect(),
        recycle_includes_metadata: true,
        transactional_snapshot: false,
    })
}
pub(crate) fn collect() -> io::Result<Report> {
    let data = data::open_root()?;
    collect_at(&data, LIMITS)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom};
    #[test]
    fn sparse_allocation_shared_links_and_unsupported_entries_are_reported_without_following() {
        let base = std::env::temp_dir().join(format!("elysium-usage-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let data = File::open(&base).unwrap();
        let files = application_data::private_child(&data, "files").unwrap();
        let recycle = application_data::private_child(&data, "file-recycle").unwrap();
        fs::write(base.join("files/plain"), b"abc").unwrap();
        fs::write(base.join("file-recycle/content"), b"trash").unwrap();
        let mut sparse = File::create(base.join("files/sparse")).unwrap();
        sparse.seek(SeekFrom::Start(1024 * 1024 - 1)).unwrap();
        sparse.write_all(&[1]).unwrap();
        sparse.sync_all().unwrap();
        fs::hard_link(base.join("files/plain"), base.join("files/shared")).unwrap();
        let report = collect_at(&data, LIMITS).unwrap();
        assert!(report.complete);
        assert_eq!(report.user_files.logical_bytes, 1024 * 1024 + 6);
        assert_eq!(report.user_files.regular_files, 3);
        assert_eq!(report.user_files.deduplicated_entries, 1);
        assert_eq!(report.user_files.shared_files, 2);
        assert!(report.user_files.allocated_bytes < report.user_files.logical_bytes);
        assert_eq!(report.recycle.logical_bytes, 5);
        std::os::unix::fs::symlink("/etc/passwd", base.join("files/link")).unwrap();
        let report = collect_at(&data, LIMITS).unwrap();
        assert!(!report.complete);
        assert!(report.limit_reasons.contains(&"unsupportedEntry"));
        assert_eq!(report.user_files.logical_bytes, 1024 * 1024 + 6);
        let report = collect_at(
            &data,
            Limits {
                entries: 1,
                ..LIMITS
            },
        )
        .unwrap();
        assert!(!report.complete);
        assert!(report.limit_reasons.contains(&"entryLimit"));
        assert_eq!(report.scanned_entries, 1);
        drop((files, recycle, sparse));
        fs::remove_dir_all(base).unwrap();
    }
}
