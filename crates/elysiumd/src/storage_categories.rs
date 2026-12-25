//! Disk blocks belonging to known consumers on the installed Data filesystem.
use super::*;
use std::os::fd::FromRawFd;

const FILES: &str = "files";
const RECYCLE: &str = "file-recycle";
const APPS: &str = "applications";
const CACHE: &str = "applications/elysium.chat/components";
const CONTAINERS: &str = "applications/elysium.system/containers";
const LOGS: &str = "boot-diagnostics";
const UPDATES: &str = "system-update";
const MAX_ENTRIES: usize = 131_072;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Category {
    allocated_bytes: u64,
    complete: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Categories {
    user_files: Category,
    applications: Category,
    cache: Category,
    logs: Category,
    containers: Category,
    updates: Category,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Report {
    pool: serde_json::Value,
    categories: Categories,
    unattributed_bytes: Option<u64>,
}

impl Categories {
    fn all(&self) -> [&Category; 6] {
        [
            &self.user_files,
            &self.applications,
            &self.cache,
            &self.logs,
            &self.containers,
            &self.updates,
        ]
    }
}

impl Report {
    pub(crate) fn complete(&self) -> bool {
        self.unattributed_bytes.is_some() && self.categories.all().iter().all(|c| c.complete)
    }
}

// The optional Docker engine makes its own data directory a shared self-bind.
// All other mount boundaries are excluded by open_beneath. Match the specific
// mount actually opened, including its source subtree and filesystem device.
fn open_graph(data: &File) -> io::Result<File> {
    let parent = super::super::storage_files::open_beneath(
        data,
        c"applications/elysium.system",
        libc::O_PATH | libc::O_DIRECTORY,
    )?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c"containers".as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let dev = data.metadata()?.dev();
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))?;
    let inventory = fs::read_to_string("/proc/self/mountinfo")?;
    let data_path = fs::read_link(format!("/proc/self/fd/{}", data.as_raw_fd()))?;
    let device = format!("{}:{}", libc::major(dev), libc::minor(dev));
    if file.metadata()?.dev() != dev || !is_graph_mount(&info, &inventory, &device, &data_path) {
        return Err(refused(
            "container directory is not the installed data self-bind",
        ));
    }
    Ok(file)
}

fn is_graph_mount(info: &str, inventory: &str, device: &str, data_path: &Path) -> bool {
    let id = info
        .lines()
        .find_map(|l| l.strip_prefix("mnt_id:"))
        .map(str::trim);
    let expected = format!("/{CONTAINERS}");
    let mount_point = data_path.join(CONTAINERS);
    inventory.lines().any(|line| {
        let fields: Vec<_> = line.split_whitespace().take(5).collect();
        fields.len() == 5
            && Some(fields[0]) == id
            && fields[2] == device
            && fields[3] == expected
            && Path::new(fields[4]) == mount_point
    })
}

struct Scan<'a> {
    linked: &'a mut HashSet<(u64, u64)>,
    deadline: Instant,
    remaining: usize,
    result: Category,
}

impl Scan<'_> {
    fn within_budget(&mut self) -> bool {
        if self.remaining == 0 || Instant::now() >= self.deadline {
            self.result.complete = false;
            return false;
        }
        true
    }

    fn walk(&mut self, entry: &File, path: &Path, depth: usize) -> io::Result<()> {
        if !self.within_budget() {
            return Ok(());
        }
        self.remaining -= 1;
        let before = entry.metadata()?;
        // Directories are reached only through real entries on this mount.
        // Ordinary symlinks contribute their own allocated blocks, never their targets.
        if !before.is_dir()
            && before.nlink() > 1
            && !self.linked.insert((before.dev(), before.ino()))
        {
            return Ok(());
        }
        self.result.allocated_bytes = before
            .blocks()
            .checked_mul(512)
            .and_then(|bytes| self.result.allocated_bytes.checked_add(bytes))
            .filter(|bytes| *bytes <= MAX_SAFE_BYTES)
            .ok_or_else(|| refused("category allocation overflow"))?;
        if !before.is_dir() {
            return Ok(());
        }
        if depth >= 32 {
            self.result.complete = false;
            return Ok(());
        }

        // Pin the parent while reading children. O_PATH|O_NOFOLLOW also permits
        // observing the final symlink itself with RESOLVE_NO_SYMLINKS.
        let directory = fs::read_dir(format!("/proc/self/fd/{}", entry.as_raw_fd()))?;
        for child in directory {
            if !self.within_budget() {
                break;
            }
            let child = match child {
                Ok(child) => child,
                Err(_) => {
                    self.result.complete = false;
                    self.remaining -= 1;
                    continue;
                }
            };
            let name = child.file_name();
            let rel = path.join(&name);
            if rel == Path::new(CACHE) || rel == Path::new(CONTAINERS) {
                continue;
            }
            let name = CString::new(name.as_bytes()).map_err(io::Error::other)?;
            let child = super::super::storage_files::open_beneath(
                entry,
                &name,
                libc::O_PATH | libc::O_NOFOLLOW,
            );
            match child {
                Ok(child) => {
                    if self.walk(&child, &rel, depth + 1).is_err() {
                        self.result.complete = false;
                    }
                }
                Err(_) => {
                    self.result.complete = false;
                    self.remaining -= 1;
                }
            }
        }
        let after = entry.metadata()?;
        if (
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        ) != (
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        ) {
            self.result.complete = false;
        }
        Ok(())
    }
}

fn measure(
    data: &File,
    roots: &[&str],
    linked: &mut HashSet<(u64, u64)>,
    millis: u64,
    entries: usize,
) -> Category {
    let mut scan = Scan {
        linked,
        remaining: entries,
        deadline: Instant::now() + Duration::from_millis(millis),
        result: Category {
            allocated_bytes: 0,
            complete: true,
        },
    };
    for &root in roots {
        if !scan.within_budget() {
            break;
        }
        let name = CString::new(root).expect("constant Data directory");
        let mut directory = super::super::storage_files::open_beneath(
            data,
            &name,
            libc::O_RDONLY | libc::O_DIRECTORY,
        );
        if root == CONTAINERS
            && directory
                .as_ref()
                .is_err_and(|err| err.raw_os_error() == Some(libc::EXDEV))
        {
            directory = open_graph(data);
        }
        match directory {
            Ok(file) => {
                if scan.walk(&file, Path::new(root), 0).is_err() {
                    scan.result.complete = false;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(_) => scan.result.complete = false,
        }
    }
    scan.result
}

fn collect_at(data: &File, entries: usize) -> io::Result<Report> {
    let mut linked = HashSet::new();
    // Independent budgets keep a large runtime from starving small categories.
    // User files have priority when a hard link spans more than one category.
    let user_files = measure(data, &[FILES, RECYCLE], &mut linked, 1000, entries);
    let cache = measure(data, &[CACHE], &mut linked, 400, entries);
    let logs = measure(data, &[LOGS], &mut linked, 300, entries);
    let updates = measure(data, &[UPDATES], &mut linked, 300, entries);
    let containers = measure(data, &[CONTAINERS], &mut linked, 2000, entries);
    let applications = measure(data, &[APPS], &mut linked, 4000, entries);
    let categories = Categories {
        user_files,
        applications,
        cache,
        logs,
        containers,
        updates,
    };
    let attributed: u64 = categories.all().iter().map(|c| c.allocated_bytes).sum();
    let pool = application_data::storage_pool_snapshot_at(data)?;
    let unattributed_bytes = pool["usedBytes"]
        .as_u64()
        .and_then(|used| used.checked_sub(attributed));
    Ok(Report {
        pool,
        categories,
        unattributed_bytes,
    })
}

pub(crate) fn collect() -> io::Result<Report> {
    collect_at(&data::open_root()?, MAX_ENTRIES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn directory(name: &str) -> PathBuf {
        let base =
            std::env::temp_dir().join(format!("elysium-categories-{name}-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        base
    }

    fn allocated(path: &Path) -> u64 {
        path.symlink_metadata().unwrap().blocks() * 512
    }

    #[test]
    fn container_observation_accepts_only_the_opened_graph_self_bind() {
        let valid = "26 23 254:4 /applications/elysium.system/containers /mnt/elysium-data/applications/elysium.system/containers rw,nosuid,nodev,noexec - ext4 /dev/vda4 rw";
        let root = Path::new(data::DATA_ROOT);
        assert!(is_graph_mount(
            "pos: 0\nmnt_id:\t26\n",
            valid,
            "254:4",
            root
        ));
        assert!(!is_graph_mount("mnt_id: 25", valid, "254:4", root));
        assert!(!is_graph_mount("mnt_id: 26", valid, "254:5", root));
        assert!(!is_graph_mount(
            "mnt_id: 26",
            &valid.replace(" /applications/", " /files/"),
            "254:4",
            root
        ));
        assert!(!is_graph_mount(
            "mnt_id: 26",
            &valid.replace(" /mnt/elysium-data/", " /mnt/other/"),
            "254:4",
            root
        ));
    }

    #[test]
    #[ignore = "requires root in an isolated mount namespace"]
    fn real_graph_self_bind_is_counted_without_following_nested_bind_mounts() {
        use std::process::Command;
        assert_ne!(
            fs::read_link("/proc/self/ns/mnt").unwrap(),
            fs::read_link("/proc/1/ns/mnt").unwrap()
        );
        let base = directory("mounts");
        assert!(
            Command::new("mount")
                .args(["-t", "tmpfs", "-o", "size=8m,nosuid,nodev,noexec", "tmpfs"])
                .arg(&base)
                .status()
                .unwrap()
                .success()
        );
        let graph = base.join(CONTAINERS);
        let other = base.join("unrelated");
        let nested = graph.join("merged");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir(&other).unwrap();
        fs::write(graph.join("layer"), vec![6; 48_000]).unwrap();
        fs::write(other.join("elsewhere"), vec![1; 96_000]).unwrap();
        let data = File::open(&base).unwrap();
        let expected = allocated(&graph) + allocated(&graph.join("layer"));
        assert!(
            Command::new("mount")
                .arg("--bind")
                .arg(&graph)
                .arg(&graph)
                .status()
                .unwrap()
                .success()
        );
        let full = collect_at(&data, MAX_ENTRIES).unwrap();
        assert!(full.categories.containers.complete);
        assert_eq!(
            full.categories.containers.allocated_bytes,
            expected + allocated(&nested)
        );
        assert!(
            Command::new("mount")
                .arg("--bind")
                .arg(&other)
                .arg(&nested)
                .status()
                .unwrap()
                .success()
        );
        let partial = collect_at(&data, MAX_ENTRIES).unwrap();
        assert!(!partial.categories.containers.complete);
        assert_eq!(partial.categories.containers.allocated_bytes, expected);
        drop(data);
        assert!(
            Command::new("umount")
                .arg("-R")
                .arg(&base)
                .status()
                .unwrap()
                .success()
        );
        fs::remove_dir(base).unwrap();
    }

    #[test]
    fn separates_the_installed_runtime_component_archive_graph_logs_and_user_data() {
        let base = directory("layout");
        for root in [
            FILES,
            RECYCLE,
            CACHE,
            LOGS,
            CONTAINERS,
            UPDATES,
            "applications/elysium.chat/qq-runtime",
        ] {
            fs::create_dir_all(base.join(root)).unwrap();
            fs::write(base.join(root).join("sample"), vec![7; 13_107]).unwrap();
        }
        let relative = "applications/elysium.chat/qq-runtime";
        let runtime = base.join(relative);
        let link = runtime.join("runtime-link");
        symlink("/proc", &link).unwrap();
        fs::hard_link(base.join(FILES).join("sample"), runtime.join("shared")).unwrap();
        let sparse = File::create(base.join(UPDATES).join("sparse.ext4")).unwrap();
        sparse.set_len(1024 * 1024 * 1024).unwrap();
        fs::write(base.join("other"), [1; 4096]).unwrap();
        let report = collect_at(&File::open(&base).unwrap(), MAX_ENTRIES).unwrap();
        let sample_bytes =
            |dir: &str| allocated(&base.join(dir)) + allocated(&base.join(dir).join("sample"));
        assert!(report.complete());
        assert_eq!(report.categories.cache.allocated_bytes, sample_bytes(CACHE));
        assert_eq!(report.categories.logs.allocated_bytes, sample_bytes(LOGS));
        assert_eq!(
            report.categories.containers.allocated_bytes,
            sample_bytes(CONTAINERS)
        );
        assert_eq!(
            report.categories.updates.allocated_bytes,
            sample_bytes(UPDATES) + allocated(&base.join(UPDATES).join("sparse.ext4"))
        );
        assert_eq!(
            report.categories.user_files.allocated_bytes,
            sample_bytes(FILES) + sample_bytes(RECYCLE)
        );
        assert_eq!(
            report.categories.applications.allocated_bytes,
            sample_bytes(relative)
                + allocated(&link)
                + allocated(&base.join(APPS))
                + allocated(&base.join("applications/elysium.chat"))
                + allocated(&base.join("applications/elysium.system"))
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn missing_categories_are_zero_and_partial_trees_cannot_starve_other_categories() {
        let base = directory("budgets");
        fs::create_dir(base.join(FILES)).unwrap();
        fs::create_dir(base.join(LOGS)).unwrap();
        fs::write(base.join(LOGS).join("boot"), [7; 16]).unwrap();
        for i in 0..8 {
            fs::write(base.join(FILES).join(i.to_string()), [1; 16]).unwrap();
        }
        symlink(base.join(FILES), base.join(UPDATES)).unwrap();
        let report = collect_at(&File::open(&base).unwrap(), 3).unwrap();
        assert!(!report.complete());
        assert!(!report.categories.user_files.complete);
        assert!(report.categories.applications.complete);
        assert_eq!(report.categories.applications.allocated_bytes, 0);
        assert!(!report.categories.updates.complete);
        assert_eq!(report.categories.updates.allocated_bytes, 0);
        assert!(report.categories.logs.complete);
        assert!(report.categories.logs.allocated_bytes > 0);
        fs::remove_dir_all(base).unwrap();
    }
}
