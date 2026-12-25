//! Fixed host-loader snapshots used by the launcher's private readonly /lib.
use super::{MAX_BYTES, SEALS, invalid, stamp};
#[cfg(test)]
use crate::package_candidate_inputs::seal;
use crate::package_candidate_inputs::{open, seal_source};
use crate::package_candidate_native::elf;
#[cfg(test)]
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::os::unix::fs::FileExt;
use std::{
    collections::BTreeSet,
    fs::File,
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
};

const SOURCES: [(&str, &str, &[&str]); 7] = [
    ("libc.so", "/lib/libc.so", &[]),
    ("libgcc_s.so.1", "/lib/libgcc_s.so.1", &["libc.so"]),
    (
        "libubox.so.20260213",
        "/lib/libubox.so.20260213",
        &["libgcc_s.so.1", "libc.so"],
    ),
    (
        "libubus.so.20251202",
        "/lib/libubus.so.20251202",
        &["libubox.so.20260213", "libgcc_s.so.1", "libc.so"],
    ),
    (
        "libuci.so.20250120",
        "/lib/libuci.so.20250120",
        &["libubox.so.20260213", "libgcc_s.so.1", "libc.so"],
    ),
    (
        "libblobmsg_json.so.20260213",
        "/lib/libblobmsg_json.so.20260213",
        &[
            "libubox.so.20260213",
            "libjson-c.so.5",
            "libgcc_s.so.1",
            "libc.so",
        ],
    ),
    (
        "libjson-c.so.5",
        "/usr/lib/libjson-c.so.5.4.0",
        &["libgcc_s.so.1", "libc.so"],
    ),
];
const LAUNCHER_NEEDED: &[&str] = &[
    "libubox.so.20260213",
    "libubus.so.20251202",
    "libuci.so.20250120",
    "libblobmsg_json.so.20260213",
    "libgcc_s.so.1",
    "libc.so",
];
const SELECTORS: [(&str, &str, &str); 2] = [
    ("/lib", "ld-musl-x86_64.so.1", "libc.so"),
    ("/usr/lib", "libjson-c.so.5", "libjson-c.so.5.4.0"),
];
struct Entry {
    sealed: File,
    report: serde_json::Value,
}
#[path = "package_candidate_launcher_view.rs"]
mod view;
pub(crate) use view::Child;

pub(super) struct Dependencies {
    owner: u32,
    entries: Vec<Entry>,
    total_bytes: u64,
}
fn names(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| (*value).into()).collect()
}
#[cfg(test)]
fn read(file: &File) -> io::Result<Vec<u8>> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || !(64..=MAX_BYTES).contains(&metadata.len()) {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(metadata.len() as usize)
        .map_err(|_| io::Error::from_raw_os_error(libc::ENOMEM))?;
    bytes.resize(metadata.len() as usize, 0);
    file.read_exact_at(&mut bytes, 0)?;
    Ok(bytes)
}
fn selectors(root: &Path) -> io::Result<()> {
    for (parent, name, expected) in SELECTORS {
        let parent = open(root, parent)?;
        let metadata = parent.metadata()?;
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7022 != 0
        {
            return Err(invalid());
        }
        let path = format!("/proc/self/fd/{}/{name}", parent.as_raw_fd());
        let before = std::fs::symlink_metadata(&path)?;
        if !before.is_symlink()
            || before.uid() != unsafe { libc::geteuid() }
            || std::fs::read_link(&path)? != Path::new(expected)
            || stamp(&before) != stamp(&std::fs::symlink_metadata(&path)?)
        {
            return Err(invalid());
        }
    }
    Ok(())
}
// Borrow immutable launcher bytes without allocating a complete second image.
fn launcher_info(file: &File) -> io::Result<crate::package_candidate_native::Elf> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || !(64..=MAX_BYTES).contains(&metadata.len())
        || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
    {
        return Err(invalid());
    }
    let view = crate::package_candidate_runtime::SealedView::open(file, metadata.len() as usize)?;
    let bytes = view.bytes();
    elf(bytes)
}

impl Dependencies {
    pub(super) fn child(&self, volume: &Path, pinned: &File) -> io::Result<Child> {
        self.validate()?;
        Child::new(volume, pinned, &self.entries)
    }
    pub(super) fn check(&self, pid: u32, loaded: bool, image: &File) -> io::Result<()> {
        self.validate()?;
        view::check(pid, loaded, image, &self.entries)
    }
    pub(super) fn capture(root: &Path, launcher: &File) -> io::Result<Self> {
        let info = launcher_info(launcher)?;
        if !info.interpreter || info.needed != names(LAUNCHER_NEEDED) {
            return Err(invalid());
        }
        // Pin and verify each fixed ancestor, including /usr independently of
        // /usr/lib. Never search PATH, loader configuration or candidate paths.
        let mut directories = Vec::new();
        for path in ["/lib", "/usr", "/usr/lib"] {
            let file = open(root, path)?;
            let metadata = file.metadata()?;
            if !metadata.is_dir()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o7022 != 0
            {
                return Err(invalid());
            }
            directories.push((path, file, metadata));
        }
        selectors(root)?;
        let mut originals = Vec::new();
        let mut entries = Vec::new();
        let mut total_bytes = 0u64;
        for (name, path, needed) in SOURCES {
            let source = open(root, path)?;
            let before = source.metadata()?;
            if !before.is_file()
                || before.nlink() != 1
                || before.uid() != unsafe { libc::geteuid() }
                || before.mode() & 0o7022 != 0
            {
                return Err(invalid());
            }
            total_bytes = total_bytes
                .checked_add(before.len())
                .filter(|total| *total <= MAX_BYTES)
                .ok_or_else(invalid)?;
            if !(64..=MAX_BYTES).contains(&before.len()) {
                return Err(invalid());
            }
            let (sealed, sha256) = seal_source(&source, before.len())?;
            let info = {
                let view = crate::package_candidate_runtime::SealedView::open(
                    &sealed,
                    before.len() as usize,
                )?;
                elf(view.bytes())?
            };
            if info.interpreter
                || info.needed != names(needed)
                || stamp(&before) != stamp(&source.metadata()?)
            {
                return Err(invalid());
            }
            if unsafe { libc::fchmod(sealed.as_raw_fd(), 0o500) } != 0 {
                return Err(io::Error::last_os_error());
            }
            entries.push(Entry {
                sealed,
                report: serde_json::json!({
                    "name":name,"source":path,"bytes":before.len(),
                    "sha256":sha256,"needed":info.needed,
                }),
            });
            originals.push((path, source, before));
        }
        // Joint end-of-capture checks. These do not quiesce hostile root or
        // establish an atomic host filesystem snapshot.
        for (path, source, before) in originals {
            if stamp(&before) != stamp(&source.metadata()?)
                || stamp(&before) != stamp(&open(root, path)?.metadata()?)
            {
                return Err(invalid());
            }
        }
        for (path, original, before) in directories {
            let a = original.metadata()?;
            let b = open(root, path)?.metadata()?;
            if (
                before.dev(),
                before.ino(),
                before.mode(),
                before.uid(),
                before.gid(),
            ) != (a.dev(), a.ino(), a.mode(), a.uid(), a.gid())
                || (a.dev(), a.ino(), a.mode(), a.uid(), a.gid())
                    != (b.dev(), b.ino(), b.mode(), b.uid(), b.gid())
            {
                return Err(invalid());
            }
        }
        selectors(root)?;
        let value = Self {
            owner: std::process::id(),
            entries,
            total_bytes,
        };
        value.validate()?;
        Ok(value)
    }
    pub(super) fn validate(&self) -> io::Result<()> {
        if self.owner != std::process::id() || self.entries.len() != SOURCES.len() {
            return Err(invalid());
        }
        for entry in &self.entries {
            let metadata = entry.sealed.metadata()?;
            if !metadata.is_file()
                || metadata.nlink() != 0
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o7777 != 0o500
                || Some(metadata.len()) != entry.report["bytes"].as_u64()
                || unsafe { libc::fcntl(entry.sealed.as_raw_fd(), libc::F_GET_SEALS) } != SEALS
                || unsafe { libc::fcntl(entry.sealed.as_raw_fd(), libc::F_GETFD) }
                    != libc::FD_CLOEXEC
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
    pub(super) fn report(&self) -> io::Result<serde_json::Value> {
        self.validate()?;
        Ok(serde_json::json!({
            "scope":"sealedHostLauncherStartupDependenciesOnly", "totalBytes":self.total_bytes,
            "files":self.entries.iter().map(|entry| &entry.report).collect::<Vec<_>>(),
            "interpreter":"/lib/ld-musl-x86_64.so.1", "executionUsesSnapshots":true,
            "libraryPath":"/lib", "privateBinding":"/lib", "volumeBytes":crate::package_candidate_bundle::LAUNCHER_DATA_CAPACITY,
            "volumeInodes":32,
            "canExecute":false,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
    };
    fn image(interpreter: bool, needed: &[&str]) -> Vec<u8> {
        let mut b = vec![0; 4096];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        b[16..18].copy_from_slice(&3u16.to_le_bytes());
        b[18..20].copy_from_slice(&62u16.to_le_bytes());
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[52..54].copy_from_slice(&64u16.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        b[56..58].copy_from_slice(&(if interpreter { 3u16 } else { 2u16 }).to_le_bytes());
        b[64..68].copy_from_slice(&1u32.to_le_bytes());
        b[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
        b[96..104].copy_from_slice(&4096u64.to_le_bytes());
        b[104..112].copy_from_slice(&4096u64.to_le_bytes());
        b[120..124].copy_from_slice(&2u32.to_le_bytes());
        b[128..136].copy_from_slice(&512u64.to_le_bytes());
        b[136..144].copy_from_slice(&0x400200u64.to_le_bytes());
        b[152..160].copy_from_slice(&((needed.len() as u64 + 3) * 16).to_le_bytes());
        let mut strings = vec![0];
        let mut tags = Vec::new();
        for name in needed {
            tags.push((1u64, strings.len() as u64));
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
        }
        tags.extend([(5, 0x400400), (10, strings.len() as u64), (0, 0)]);
        for (i, (tag, value)) in tags.into_iter().enumerate() {
            b[512 + i * 16..520 + i * 16].copy_from_slice(&tag.to_le_bytes());
            b[520 + i * 16..528 + i * 16].copy_from_slice(&value.to_le_bytes());
        }
        b[1024..1024 + strings.len()].copy_from_slice(&strings);
        if interpreter {
            let value = b"/lib/ld-musl-x86_64.so.1\0";
            b[176..180].copy_from_slice(&3u32.to_le_bytes());
            b[184..192].copy_from_slice(&2048u64.to_le_bytes());
            b[208..216].copy_from_slice(&(value.len() as u64).to_le_bytes());
            b[2048..2048 + value.len()].copy_from_slice(value);
        }
        b
    }
    struct Fixture(PathBuf, File);
    impl Fixture {
        fn new() -> Self {
            Self::under(&std::env::temp_dir())
        }
        fn under(parent: &Path) -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = parent.join(format!(
                "elysium-launcher-deps-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            fs::create_dir(root.join("lib")).unwrap();
            fs::create_dir(root.join("usr")).unwrap();
            fs::create_dir(root.join("usr/lib")).unwrap();
            for (_, path, needed) in SOURCES {
                fs::write(root.join(&path[1..]), image(false, needed)).unwrap();
            }
            for (parent, name, target) in SELECTORS {
                symlink(target, root.join(&parent[1..]).join(name)).unwrap();
            }
            Self(root, seal(&image(true, LAUNCHER_NEEDED)).unwrap())
        }
        fn capture(&self) -> io::Result<Dependencies> {
            Dependencies::capture(&self.0, &self.1)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn prepared_source_heap_refusal_returns_without_aborting() {
        const TEST: &str = "package_candidate_bundle::launcher::dependencies::tests::prepared_source_heap_refusal_returns_without_aborting";
        crate::package_preparation_heap_tests::verify(
            TEST,
            "originalLauncherDependenciesHeapOnly",
            |parent| {
                let f = Fixture::under(parent);
                File::options()
                    .write(true)
                    .open(f.0.join("lib/libc.so"))
                    .unwrap()
                    .set_len(7 * 1024 * 1024)
                    .unwrap();
                let root = f.0.clone();
                (f, root, "/lib/libc.so")
            },
            |root| {
                let launcher = seal(&image(true, LAUNCHER_NEEDED))?;
                let value = Dependencies::capture(root, &launcher)?;
                assert_eq!(value.entries.len(), 7);
                assert!(value.total_bytes <= MAX_BYTES);
                let entry = value
                    .entries
                    .iter()
                    .find(|e| e.report["source"] == "/lib/libc.so")
                    .unwrap();
                Ok((
                    entry.report["bytes"].as_u64().unwrap(),
                    entry.report["sha256"].as_str().unwrap().to_owned(),
                ))
            },
        );
    }
    #[test]
    fn streamed_source_capture_avoids_whole_heap_under_data_limit() {
        const TEST: &str = "package_candidate_bundle::launcher::dependencies::tests::streamed_source_capture_avoids_whole_heap_under_data_limit";
        crate::package_preparation_heap_tests::verify_streamed_data(
            TEST,
            "launcherDependenciesSourceCaptureDataOnly",
            true,
            |parent| {
                let f = Fixture::under(parent);
                File::options()
                    .write(true)
                    .open(f.0.join("lib/libc.so"))
                    .unwrap()
                    .set_len(7 * 1024 * 1024)
                    .unwrap();
                let root = f.0.clone();
                (f, root, "/lib/libc.so")
            },
            |root| {
                let launcher = seal(&image(true, LAUNCHER_NEEDED))?;
                let value = Dependencies::capture(root, &launcher)?;
                assert_eq!(value.entries.len(), 7);
                assert!(value.total_bytes <= MAX_BYTES);
                let entry = value
                    .entries
                    .iter()
                    .find(|e| e.report["source"] == "/lib/libc.so")
                    .unwrap();
                Ok((
                    entry.report["bytes"].as_u64().unwrap(),
                    entry.report["sha256"].as_str().unwrap().to_owned(),
                ))
            },
        );
    }
    #[test]
    #[ignore = "requires a disposable OpenWrt guest and its actual memory controller"]
    fn prepared_source_physical_pressure_refuses_and_readmits() {
        const TEST: &str = "package_candidate_bundle::launcher::dependencies::tests::prepared_source_physical_pressure_refuses_and_readmits";
        crate::package_preparation_heap_tests::verify_physical(
            TEST,
            "streamedLauncherDependenciesPreparationSourceMemoryOnly",
            |parent| {
                let f = Fixture::under(parent);
                File::options()
                    .write(true)
                    .open(f.0.join("lib/libc.so"))
                    .unwrap()
                    .set_len(7 * 1024 * 1024)
                    .unwrap();
                let root = f.0.clone();
                (f, root, "/lib/libc.so")
            },
            |root| {
                let launcher = seal(&image(true, LAUNCHER_NEEDED))?;
                let value = Dependencies::capture(root, &launcher)?;
                assert_eq!(value.entries.len(), 7);
                assert!(value.total_bytes <= MAX_BYTES);
                let entry = value
                    .entries
                    .iter()
                    .find(|e| e.report["source"] == "/lib/libc.so")
                    .unwrap();
                Ok((
                    entry.report["bytes"].as_u64().unwrap(),
                    entry.report["sha256"].as_str().unwrap().to_owned(),
                ))
            },
        );
    }
    #[test]
    fn dependency_snapshots_survive_source_changes_and_describe_private_startup() {
        let f = Fixture::new();
        let value = f.capture().unwrap();
        fs::write(f.0.join("lib/libc.so"), b"overwritten source").unwrap();
        fs::remove_file(f.0.join("usr/lib/libjson-c.so.5.4.0")).unwrap();
        value.validate().unwrap();
        let report = value.report().unwrap();
        assert_eq!(report["totalBytes"], 7 * 4096);
        assert_eq!(report["executionUsesSnapshots"], true);
        assert_eq!(report["canExecute"], false);
        for entry in &value.entries {
            assert_eq!(
                format!("{:x}", Sha256::digest(read(&entry.sealed).unwrap())),
                entry.report["sha256"]
            );
            assert!(entry.sealed.write_at(b"bad", 0).is_err());
            assert!(entry.sealed.set_len(0).is_err());
        }
    }
    #[test]
    fn refuses_unknown_transitive_dependencies_and_loader_search_paths() {
        for case in 0..4 {
            let mut f = Fixture::new();
            match case {
                0 => fs::write(
                    f.0.join("lib/libubox.so.20260213"),
                    image(false, &["unlisted.so"]),
                )
                .unwrap(),
                1 => f.1 = seal(&image(true, &["unlisted.so"])).unwrap(),
                2 => {
                    let mut bytes = image(false, &["libc.so"]);
                    bytes[512..520].copy_from_slice(&29u64.to_le_bytes());
                    fs::write(f.0.join("lib/libgcc_s.so.1"), bytes).unwrap();
                }
                _ => fs::write(f.0.join("lib/libc.so"), image(true, &[])).unwrap(),
            }
            assert!(f.capture().is_err(), "case {case}");
        }
    }
    #[test]
    fn refuses_unsafe_sources_and_redirected_selectors_or_ancestors() {
        for case in 0..7 {
            let f = Fixture::new();
            let path = f.0.join("lib/libc.so");
            match case {
                0 => fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap(),
                1 => fs::hard_link(&path, f.0.join("alias")).unwrap(),
                2 => {
                    fs::remove_file(&path).unwrap();
                    symlink("libgcc_s.so.1", &path).unwrap();
                }
                3 => {
                    let p = f.0.join("lib/ld-musl-x86_64.so.1");
                    fs::remove_file(&p).unwrap();
                    symlink("../lib/libc.so", p).unwrap();
                }
                4 => {
                    let p = f.0.join("usr/lib/libjson-c.so.5");
                    fs::remove_file(&p).unwrap();
                    symlink("/tmp/alternate", p).unwrap();
                }
                5 => {
                    fs::set_permissions(f.0.join("usr"), fs::Permissions::from_mode(0o777)).unwrap()
                }
                _ => {
                    fs::rename(f.0.join("lib"), f.0.join("old-lib")).unwrap();
                    symlink("old-lib", f.0.join("lib")).unwrap();
                }
            }
            assert!(f.capture().is_err(), "case {case}");
        }
    }
    #[test]
    fn dependency_snapshots_reject_changed_mode_and_foreign_owner_process() {
        let f = Fixture::new();
        let mut value = f.capture().unwrap();
        value.owner += 1;
        assert!(value.report().is_err());
        value.owner = std::process::id();
        value.entries[0]
            .sealed
            .set_permissions(fs::Permissions::from_mode(0o700))
            .unwrap();
        assert!(value.validate().is_err());
    }

    #[test]
    fn sealed_launcher_view_preserves_parser_results_and_releases_mappings() {
        use std::io::Write;
        use std::os::fd::FromRawFd;
        fn identity(line: &str) -> Option<(u64, u64, u64)> {
            let mut fields = line.split_ascii_whitespace();
            let (major, minor) = fields.nth(3)?.split_once(':')?;
            Some((
                u64::from_str_radix(major, 16).ok()?,
                u64::from_str_radix(minor, 16).ok()?,
                fields.next()?.parse().ok()?,
            ))
        }
        fn mappings(file: &File) -> usize {
            let metadata = file.metadata().unwrap();
            let expected = (
                libc::major(metadata.dev()) as u64,
                libc::minor(metadata.dev()) as u64,
                metadata.ino(),
            );
            fs::read_to_string("/proc/self/maps")
                .unwrap()
                .lines()
                .filter(|line| identity(line) == Some(expected))
                .count()
        }
        // Inode numbers are unique within a device, not across all mappings.
        let foreign = "1000-2000 r--p 00000000 00:17 42 /foreign\n".repeat(4);
        assert_eq!(
            foreign
                .lines()
                .filter(|line| line.split_ascii_whitespace().nth(4) == Some("42"))
                .count(),
            4
        );
        assert_eq!(
            foreign
                .lines()
                .filter(|line| identity(line) == Some((0, 1, 42)))
                .count(),
            0
        );
        assert_eq!(
            identity("1000-2000 r--p 00000000 00:01 42 /owned"),
            Some((0, 1, 42))
        );
        assert_ne!(
            identity("1000-2000 r--p 00000000 00:01 43 /other"),
            Some((0, 1, 42))
        );
        for malformed in [
            "",
            "missing fields",
            "1000-2000 r--p 0 xx:01 42 /bad",
            "1000-2000 r--p 0 00:01 overflow /bad",
        ] {
            assert_eq!(identity(malformed), None);
        }
        for case in 0..10 {
            let mut bytes = image(true, LAUNCHER_NEEDED);
            match case {
                0 => {}
                1 => bytes.resize(MAX_BYTES as usize, 0),
                2 => bytes[0] = 0,
                3 => bytes[136..144].copy_from_slice(&0x400201u64.to_le_bytes()),
                4 => bytes = image(true, &["libc.so", "libc.so"]),
                5 => bytes[512..520].copy_from_slice(&29u64.to_le_bytes()),
                6 => bytes[56..58].copy_from_slice(&65u16.to_le_bytes()),
                7 => bytes[152..160].copy_from_slice(&17u64.to_le_bytes()),
                8 => bytes = image(false, &[]),
                _ => bytes[184..192].copy_from_slice(&MAX_BYTES.to_le_bytes()),
            }
            let expected = elf(&bytes);
            let file = seal(&bytes).unwrap();
            assert_eq!(
                unsafe { libc::lseek(file.as_raw_fd(), 7, libc::SEEK_SET) },
                7
            );
            let before = stamp(&file.metadata().unwrap());
            let handles = fs::read_dir("/proc/self/fd").unwrap().count();
            assert_eq!(mappings(&file), 0);
            {
                let view =
                    crate::package_candidate_runtime::SealedView::open(&file, bytes.len()).unwrap();
                assert_eq!(mappings(&file), 1, "live mapping case {case}");
                assert_eq!(view.bytes(), bytes.as_slice());
            }
            assert_eq!(mappings(&file), 0, "released positive mapping case {case}");
            let actual = launcher_info(&file);
            match expected {
                Ok(expected) => assert_eq!(actual.unwrap(), expected, "case {case}"),
                Err(_) => assert!(actual.is_err(), "case {case}"),
            }
            assert_eq!(mappings(&file), 0, "case {case}");
            assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count(), handles);
            assert_eq!(
                unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_CUR) },
                7
            );
            assert_eq!(stamp(&file.metadata().unwrap()), before);
        }
        for missing in [
            libc::F_SEAL_WRITE,
            libc::F_SEAL_SHRINK,
            libc::F_SEAL_GROW,
            libc::F_SEAL_SEAL,
        ] {
            let fd = unsafe {
                libc::memfd_create(c"unsealed-launcher-view".as_ptr(), libc::MFD_ALLOW_SEALING)
            };
            assert!(fd >= 0);
            let mut file = unsafe { File::from_raw_fd(fd) };
            file.write_all(&image(true, LAUNCHER_NEEDED)).unwrap();
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, SEALS & !missing) },
                0
            );
            assert!(launcher_info(&file).is_err());
            assert_eq!(mappings(&file), 0);
        }
        for length in [63, MAX_BYTES + 1] {
            let fd = unsafe {
                libc::memfd_create(
                    c"invalid-launcher-view-size".as_ptr(),
                    libc::MFD_ALLOW_SEALING,
                )
            };
            assert!(fd >= 0);
            let file = unsafe { File::from_raw_fd(fd) };
            file.set_len(length).unwrap();
            assert_eq!(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, SEALS) }, 0);
            assert!(launcher_info(&file).is_err());
            assert_eq!(mappings(&file), 0);
        }
        println!(
            "launcher_mapping_identity_proof={}",
            serde_json::json!({
                "status":"PASS", "scope":"testMappingIdentityAndActualViewLifetimeOnly",
                "foreignDeviceSameInodeMappings":4, "legacyCount":4, "correctedCount":0,
                "actualViewCases":10, "liveMappingsEach":1, "mappingsAfterEachDrop":0,
                "parserResultsPreserved":true, "handlesAndOffsetsUnchanged":true,
                "productionBehaviorChanged":false
            })
        );
    }

    #[test]
    fn sealed_launcher_view_mapping_shortage_returns_without_leaking() {
        use std::io::Write;
        use std::os::fd::FromRawFd;
        const CHILD: &str = "ELYSIUM_LAUNCHER_VIEW_MAP_SHORTAGE_CHILD";
        const TEST: &str = "package_candidate_bundle::launcher::dependencies::tests::sealed_launcher_view_mapping_shortage_returns_without_leaking";
        if std::env::var_os(CHILD).is_some() {
            let file = unsafe { File::from_raw_fd(0) };
            assert_eq!(file.metadata().unwrap().len(), MAX_BYTES);
            let status = fs::read_to_string("/proc/self/status").unwrap();
            let size = status
                .lines()
                .find_map(|line| line.strip_prefix("VmSize:"))
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                * 1024;
            let extra = 4 * 1024 * 1024;
            let limit = libc::rlimit {
                rlim_cur: size + extra,
                rlim_max: size + extra,
            };
            let core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &core) }, 0);
            assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_AS, &limit) }, 0);
            let handles = fs::read_dir("/proc/self/fd").unwrap().count();
            let inode = file.metadata().unwrap().ino().to_string();
            let mappings = || {
                fs::read_to_string("/proc/self/maps")
                    .unwrap()
                    .lines()
                    .filter(|line| line.split_whitespace().nth(4) == Some(inode.as_str()))
                    .count()
            };
            let before_maps = mappings();
            assert_eq!(
                launcher_info(&file).unwrap_err().raw_os_error(),
                Some(libc::ENOMEM)
            );
            assert_eq!(fs::read_dir("/proc/self/fd").unwrap().count(), handles);
            assert_eq!(mappings(), before_maps);
            println!(
                "sealed_launcher_map_refusal=ENOMEM;sourceBytes={MAX_BYTES};extraAddressSpaceBytes={extra};handlesAndMappingsUnchanged=true"
            );
            return;
        }
        let fd = unsafe {
            libc::memfd_create(
                c"large-launcher-map-shortage".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        assert!(fd >= 0);
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(&image(true, LAUNCHER_NEEDED)).unwrap();
        file.set_len(MAX_BYTES).unwrap();
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, SEALS) }, 0);
        assert_eq!(
            launcher_info(&file).unwrap(),
            elf(&image(true, LAUNCHER_NEEDED)).unwrap()
        );
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([TEST, "--exact", "--test-threads=1", "--nocapture"])
            .env(CHILD, "1")
            .stdin(std::process::Stdio::from(file.try_clone().unwrap()))
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{:?}: {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
        );
        let output = String::from_utf8(result.stdout).unwrap();
        assert!(output.contains("sealed_launcher_map_refusal=ENOMEM;sourceBytes=8388608;extraAddressSpaceBytes=4194304;handlesAndMappingsUnchanged=true"));
        println!("{}", output.trim());
    }
}
