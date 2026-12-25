//! Isolation fixture only. Never installed in a product image.
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    time::{Duration, Instant},
};
unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
}
fn observe_preparation(pid: i32, root_offset: u64, bundle_length: u64) -> io::Result<()> {
    const BUNDLE: &str = "/tmp/update-status.elyupd";
    let process = format!("/proc/{pid}");
    let position = |fd| -> io::Result<u64> {
        let info = fs::read_to_string(format!("{process}/fdinfo/{fd}"))?;
        info.lines()
            .find_map(|line| line.strip_prefix("pos:")?.trim().parse().ok())
            .ok_or_else(|| io::Error::other("source cursor unavailable"))
    };
    let deadline = Instant::now() + Duration::from_secs(90);
    while Instant::now() < deadline {
        if !std::path::Path::new(&process).exists() {
            break;
        }
        if let Ok(journal) = fs::read_to_string("/etc/elysium/update/prepared.json")
            && journal.contains(r#""phase":"preparing""#)
        {
            for entry in fs::read_dir(format!("{process}/fd"))?.flatten() {
                if fs::read_link(entry.path())
                    .is_ok_and(|path| path == std::path::Path::new(BUNDLE))
                    && let Ok(fd) = entry.file_name().to_string_lossy().parse::<u32>()
                    && let Ok(cursor) = position(fd)
                    && cursor > root_offset + 128 * 1024
                    && cursor < bundle_length
                {
                    if unsafe { kill(pid, 19) } != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let stop_deadline = Instant::now() + Duration::from_secs(2);
                    while Instant::now() < stop_deadline {
                        let status = fs::read_to_string(format!("{process}/status"))?;
                        if status.lines().any(|line| line.starts_with("State:\tT")) {
                            let cursor = position(fd)?;
                            if cursor < bundle_length {
                                println!(
                                    "STOPPED sourceCursor={cursor} bundleBytes={bundle_length}"
                                );
                                return Ok(());
                            }
                            return Err(io::Error::other(
                                "source copying completed before the stop",
                            ));
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    return Err(io::Error::other("preparation did not stop"));
                }
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(io::Error::other(
        "preparation ended before a write could be observed",
    ))
}
fn main() -> io::Result<()> {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    if let [mode, pid, root_offset, bundle_length] = arguments.as_slice()
        && mode == "observe"
    {
        let pid = pid.parse::<i32>().map_err(io::Error::other)?;
        if pid <= 1 {
            return Err(io::Error::other("expected a preparation process ID"));
        }
        return observe_preparation(
            pid,
            root_offset.parse().map_err(io::Error::other)?,
            bundle_length.parse().map_err(io::Error::other)?,
        );
    }
    let (path, operation) = match arguments.as_slice() {
        [mode] if mode == "shared" => ("/tmp/elysium-system-mutation.lock", 1),
        [mode] if mode == "exclusive" => ("/tmp/elysium-system-mutation.lock", 2),
        [mode] if mode == "apk" => ("/lib/apk/db/lock", 2),
        _ => return Err(io::Error::other("expected shared, exclusive or apk")),
    };
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    if unsafe { flock(file.as_raw_fd(), operation | 4) } != 0 {
        return Err(io::Error::last_os_error());
    }
    println!("READY");
    io::stdout().flush()?;
    std::thread::sleep(Duration::from_secs(120));
    Ok(())
}
