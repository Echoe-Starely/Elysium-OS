// Disposable observation of visible input copies; no execution authority.
use super::*;
use std::{collections::BTreeSet, os::unix::fs::MetadataExt};

pub(super) fn observe(pid: u32, plan: &str, run: &str) -> io::Result<()> {
    guard()?;
    let configuration = fs::read(path(&format!("product-execution-{plan}/config.json")))?;
    let config: Value = serde_json::from_slice(&configuration)?;
    assert_eq!(
        config["linux"]["cgroupsPath"],
        format!("/elysium-packages/run-{run}/payload")
    );
    let manifest: Value = serde_json::from_str(
        config["annotations"]["org.elysium.candidate-inputs"]
            .as_str()
            .unwrap(),
    )?;
    let expected: Value = serde_json::from_str(
        config["annotations"]["org.elysium.candidate-input-budget"]
            .as_str()
            .unwrap(),
    )?;
    assert_eq!(manifest["planSha256"], plan);
    let root = PathBuf::from(format!("/proc/{pid}/root"));
    let device = fs::metadata(root.join("plan.json"))?.dev();
    let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
    let mut top = BTreeSet::new();
    for file in manifest["files"].as_array().unwrap() {
        let name = file["destination"].as_str().unwrap();
        assert!(name.starts_with('/') && !name.contains(".."));
        top.insert(name[1..].split('/').next().unwrap());
    }
    let mut files = Vec::new();
    let mut directories = BTreeSet::new();
    fn walk(
        root: &Path,
        entry: &Path,
        device: u64,
        page: u64,
        depth: usize,
        files: &mut Vec<Value>,
        directories: &mut BTreeSet<String>,
    ) -> io::Result<()> {
        assert!(depth <= 128 && files.len() <= 128 && directories.len() <= 128);
        let meta = fs::symlink_metadata(entry)?;
        assert_eq!(meta.dev(), device);
        assert!(!meta.is_symlink());
        let name = format!("/{}", entry.strip_prefix(root).unwrap().to_str().unwrap());
        if meta.is_dir() {
            assert!(directories.insert(name));
            for child in fs::read_dir(entry)? {
                walk(
                    root,
                    &child?.path(),
                    device,
                    page,
                    depth + 1,
                    files,
                    directories,
                )?;
            }
        } else {
            assert!(meta.is_file() && meta.len() <= 32 * 1024 * 1024);
            let bytes = fs::read(entry)?;
            assert_eq!(bytes.len() as u64, meta.len());
            files.push(json!({"destination":name,"bytes":meta.len(),"sha256":format!("{:x}",Sha256::digest(&bytes)),"dataBytes":meta.len().div_ceil(page)*page}));
        }
        Ok(())
    }
    for name in top {
        walk(
            &root,
            &root.join(name),
            device,
            page,
            0,
            &mut files,
            &mut directories,
        )?;
    }
    assert!(files.len() <= 128 && directories.len() <= 128);
    files.sort_by_key(|f| f["destination"].as_str().unwrap().to_owned());
    assert_eq!(files.len(), manifest["files"].as_array().unwrap().len());
    for file in &files {
        let matches = manifest["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["destination"] == file["destination"])
            .collect::<Vec<_>>();
        assert_eq!(matches.len(), 1);
        for key in ["bytes", "sha256"] {
            assert_eq!(matches[0][key], file[key]);
        }
    }
    let logical: u64 = files.iter().map(|f| f["bytes"].as_u64().unwrap()).sum();
    let allocated: u64 = files.iter().map(|f| f["dataBytes"].as_u64().unwrap()).sum();
    let objects = 1 + files.len() + directories.len();
    assert_eq!(
        expected["scope"],
        "preparedPrivateInputDataPagesAndObjectsOnly"
    );
    for (key, value) in [
        ("capacity", 33 * 1024 * 1024),
        ("logicalCapacity", 32 * 1024 * 1024),
        ("pageBytes", page),
        ("regularFiles", files.len() as u64),
        ("directories", directories.len() as u64),
        ("inodeCapacity", 512),
        ("requiredInodes", objects as u64),
        ("logicalFileBytes", logical),
        ("requiredDataBytes", allocated),
    ] {
        assert_eq!(expected[key], value);
    }
    for key in [
        "canExecute",
        "physicalReservation",
        "includesDirectoryAndKernelMetadata",
    ] {
        assert_eq!(expected[key], false);
    }
    let target =
        std::ffi::CString::new(root.join("plan.json").as_os_str().as_encoded_bytes()).unwrap();
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(target.as_ptr(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    assert_eq!(stat.f_frsize, page);
    let capacity = stat.f_blocks.checked_mul(stat.f_frsize).unwrap();
    let used = stat
        .f_blocks
        .checked_sub(stat.f_bfree)
        .unwrap()
        .checked_mul(stat.f_frsize)
        .unwrap();
    assert_eq!(capacity, 33 * 1024 * 1024);
    assert_eq!(used, allocated);
    assert_eq!(stat.f_files, 512);
    assert_eq!(stat.f_files - stat.f_ffree, objects as u64);
    assert_ne!(stat.f_flag & libc::ST_RDONLY, 0);
    assert_ne!(stat.f_flag & libc::ST_NOEXEC, 0);
    save(
        "input-budget-observed.json",
        &json!({"status":"PASS","scope":"independentInputCopiesDataPagesAndObjectsOnly","pid":pid,"planSha256":plan,"runId":run,"configurationSha256":format!("{:x}",Sha256::digest(&configuration)),"planned":expected,"files":files,"directories":directories,"capacityBytes":capacity,"usedDataBytes":used,"inodeCapacity":stat.f_files,"usedInodes":objects,"readonly":true,"noexec":true,"canExecute":false,"physicalReservation":false,"includesDirectoryAndKernelMetadata":false}),
    )
}
