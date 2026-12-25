// Independent disposable observation of every visible runtime copy, not a permit.
use super::*;
use std::os::unix::fs::MetadataExt;

pub(super) fn observe(pid: u32, plan: &str, run: &str) -> io::Result<()> {
    guard()?;
    let configuration = fs::read(path(&format!("product-execution-{plan}/config.json")))?;
    let config: Value = serde_json::from_slice(&configuration)?;
    assert_eq!(
        config["linux"]["cgroupsPath"],
        format!("/elysium-packages/run-{run}/payload")
    );
    let expected: Value = serde_json::from_str(
        config["annotations"]["org.elysium.candidate-runtime-data"]
            .as_str()
            .unwrap(),
    )?;
    let inodes: Value = serde_json::from_str(
        config["annotations"]["org.elysium.candidate-runtime-inodes"]
            .as_str()
            .unwrap(),
    )?;
    let root = PathBuf::from(format!("/proc/{pid}/root"));
    let device = fs::symlink_metadata(root.join("i"))?.dev();
    let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
    let mut files = Vec::new();
    let mut links = Vec::new();
    fn walk(
        root: &Path,
        entry: &Path,
        device: u64,
        page: u64,
        depth: usize,
        files: &mut Vec<Value>,
        links: &mut Vec<Value>,
    ) -> io::Result<()> {
        assert!(depth < 16 && files.len() + links.len() <= 64);
        let meta = fs::symlink_metadata(entry)?;
        assert_eq!(meta.dev(), device);
        let name = entry.strip_prefix(root).unwrap().to_str().unwrap();
        if meta.is_symlink() {
            let target = fs::read_link(entry)?;
            let bytes = target.as_os_str().as_encoded_bytes().len() as u64;
            links.push(json!({"path":name,"targetBytes":bytes,"conservativeDataBytes":(bytes+1).div_ceil(page)*page}));
        } else if meta.is_dir() {
            for child in fs::read_dir(entry)? {
                walk(root, &child?.path(), device, page, depth + 1, files, links)?;
            }
        } else {
            assert!(meta.is_file());
            files.push(
                json!({"path":name,"bytes":meta.len(),"dataBytes":meta.len().div_ceil(page)*page}),
            );
        }
        Ok(())
    }
    for name in ["candidate-apk-runner", "candidate-apk-tools", "i"] {
        walk(
            &root,
            &root.join(name),
            device,
            page,
            0,
            &mut files,
            &mut links,
        )?;
    }
    files.sort_by_key(|v| v["path"].as_str().unwrap().to_owned());
    links.sort_by_key(|v| v["path"].as_str().unwrap().to_owned());
    let logical: u64 = files.iter().map(|v| v["bytes"].as_u64().unwrap()).sum();
    let allocated: u64 = files.iter().map(|v| v["dataBytes"].as_u64().unwrap()).sum();
    let conservative: u64 = links
        .iter()
        .map(|v| v["conservativeDataBytes"].as_u64().unwrap())
        .sum();
    assert_eq!(expected["scope"], "preparedPrivateRuntimeDataPagesOnly");
    assert_eq!(expected["capacity"], 17 * 1024 * 1024);
    assert_eq!(expected["pageBytes"], page);
    assert_eq!(expected["regularFiles"], files.len());
    assert_eq!(expected["symlinks"], links.len());
    assert_eq!(inodes["files"], files.len());
    assert_eq!(inodes["symlinks"], links.len());
    assert_eq!(expected["logicalFileBytes"], logical);
    assert_eq!(expected["allocatedFileBytes"], allocated);
    assert_eq!(expected["conservativeSymlinkBytes"], conservative);
    assert_eq!(expected["requiredDataBytes"], allocated + conservative);
    for name in [
        "canExecute",
        "physicalReservation",
        "includesDirectoryAndKernelMetadata",
    ] {
        assert_eq!(expected[name], false);
    }
    let target = std::ffi::CString::new(root.join("i").as_os_str().as_encoded_bytes()).unwrap();
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(target.as_ptr(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let capacity = stat.f_blocks.checked_mul(stat.f_frsize).unwrap();
    let used = stat
        .f_blocks
        .checked_sub(stat.f_bfree)
        .unwrap()
        .checked_mul(stat.f_frsize)
        .unwrap();
    assert_eq!(capacity, 17 * 1024 * 1024);
    assert_eq!(stat.f_frsize, page);
    assert!(used >= allocated && used <= allocated + conservative);
    assert_ne!(stat.f_flag & libc::ST_RDONLY, 0);
    save(
        "runtime-data-observed.json",
        &json!({"status":"PASS","scope":"independentRuntimeCopyDataPagesOnly","pid":pid,"planSha256":plan,"runId":run,"configurationSha256":format!("{:x}",Sha256::digest(&configuration)),"planned":expected,"files":files,"links":links,"capacityBytes":capacity,"usedDataBytes":used,"source":"runtime copies and statvfs:/i","physicalReservation":false,"includesDirectoryAndKernelMetadata":false,"canExecute":false}),
    )
}
