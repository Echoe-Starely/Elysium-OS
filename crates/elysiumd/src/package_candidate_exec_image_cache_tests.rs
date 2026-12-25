use super::*;
use std::{
    ffi::CString,
    os::unix::fs::PermissionsExt,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct View(PathBuf);
impl Drop for View {
    fn drop(&mut self) {
        let path = CString::new(self.0.as_os_str().as_encoded_bytes()).unwrap();
        unsafe {
            libc::umount2(path.as_ptr(), libc::MNT_DETACH);
        }
        fs::remove_dir(&self.0).unwrap();
    }
}
fn requests() -> Option<u64> {
    let text = match fs::read_to_string("/proc/self/io") {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => panic!("process read accounting failed: {error}"),
    };
    Some(
        text.lines()
            .find_map(|l| l.strip_prefix("rchar: "))
            .unwrap()
            .trim()
            .parse()
            .unwrap(),
    )
}
fn remount(path: &CString, readonly: bool) {
    let flags = libc::MS_REMOUNT
        | libc::MS_NOSUID
        | libc::MS_NODEV
        | libc::MS_NOEXEC
        | if readonly { libc::MS_RDONLY } else { 0 };
    assert_eq!(
        unsafe {
            libc::mount(
                std::ptr::null(),
                path.as_ptr(),
                std::ptr::null(),
                flags,
                std::ptr::null(),
            )
        },
        0,
        "{}",
        io::Error::last_os_error()
    );
}
#[test]
fn readonly_original_image_reuse_avoids_body_reads_but_copies_and_changed_sources_do_not() {
    assert_eq!(
        unsafe { libc::unshare(libc::CLONE_NEWNS) },
        0,
        "{}",
        io::Error::last_os_error()
    );
    assert_eq!(
        unsafe {
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        },
        0
    );
    let base = std::env::var_os("ELYSIUM_POLICY_TEST_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let root = base.join(format!(
        "exec-image-cache-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let view = View(root);
    let target = CString::new(view.0.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(
        unsafe {
            libc::mount(
                c"tmpfs".as_ptr(),
                target.as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                c"size=8388608,mode=0700".as_ptr().cast(),
            )
        },
        0,
        "{}",
        io::Error::last_os_error()
    );
    const BYTES: usize = 2 * 1024 * 1024;
    let payload = vec![0x5au8; BYTES];
    for name in ["image", "other"] {
        fs::write(view.0.join(name), &payload).unwrap();
        fs::set_permissions(view.0.join(name), fs::Permissions::from_mode(0o500)).unwrap();
    }
    drop(payload);
    remount(&target, true);
    let original = File::open(view.0.join("image")).unwrap();
    let expected = hash(&original).unwrap();
    let cached = LoaderImage::capture(original, &expected).unwrap();
    let actual = File::open(view.0.join("image")).unwrap();
    let before = requests();
    let (digest, reused) = execution_image_hash(&actual, Some((&cached, &expected))).unwrap();
    let fast = requests().zip(before).map(|(after, before)| after - before);
    assert_eq!(digest, expected);
    assert!(reused);
    if let Some(fast) = fast {
        assert!(fast < 16384, "cached image body was read: {fast}");
    }
    let other = File::open(view.0.join("other")).unwrap();
    assert!(cached.check(&other).is_err());
    let before = requests();
    let (digest, reused) = execution_image_hash(&other, Some((&cached, &expected))).unwrap();
    let fallback = requests().zip(before).map(|(after, before)| after - before);
    assert_eq!(digest, expected);
    assert!(!reused);
    assert_eq!(fast.is_some(), fallback.is_some());
    if let Some(fallback) = fallback {
        assert!((BYTES as u64..BYTES as u64 + 65536).contains(&fallback));
    }
    remount(&target, false);
    assert!(cached.check(&actual).is_err());
    fs::write(view.0.join("image"), vec![0x33u8; BYTES]).unwrap();
    remount(&target, true);
    assert!(cached.check(&actual).is_err());
    let (changed, reused) = execution_image_hash(&actual, Some((&cached, &expected))).unwrap();
    assert!(!reused);
    assert_ne!(changed, expected);
    println!(
        "exec_image_cache_proof={}",
        serde_json::json!({"status":"PASS","scope":"originalReadonlyLoaderImageOnly","imageBytes":BYTES,"processReadAccountingAvailable":fast.is_some(),"cacheReadRequestBytes":fast,"fallbackReadRequestBytes":fallback,"sameDigestCopyNotReused":true,"writableMountRefusedForCache":true,"changedSourceNotReused":true,"fullTransactionMemoryBudget":false,"canExecute":false})
    );
    drop(other);
    drop(actual);
    drop(cached);
    drop(view);
}
