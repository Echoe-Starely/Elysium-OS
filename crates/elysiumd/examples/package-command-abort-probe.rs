//! Disposable release-mode supervisor death checks; no package or system writes.
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(2);
}
#[cfg(target_os = "linux")]
fn main() {
    if cfg!(panic = "unwind") {
        eprintln!("abort probe requires panic=abort");
        std::process::exit(2);
    }
    linux::run();
}
#[cfg(target_os = "linux")]
mod linux {
    use elysiumd::package_command;
    use std::{
        fs, io,
        os::unix::{fs::DirBuilderExt, process::ExitStatusExt},
        path::Path,
        process::Command,
        thread,
        time::{Duration, Instant},
    };
    fn ended(pid: u32) -> bool {
        fs::read_to_string(format!("/proc/{pid}/status")).map_or(true, |s| {
            s.lines()
                .any(|l| l.starts_with("State:") && l.contains('Z'))
        })
    }
    fn aborting(mode: &str, dir: &Path) {
        assert!(matches!(mode, "observer" | "guard"));
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "/bin/sh -c ': > \"$1\"; exec sleep 30' guard \"$1\" & wait",
                "guard",
            ])
            .arg(dir.join("marker"));
        let _ = package_command::capture_guarded_observed(
            command,
            4096,
            Duration::from_secs(3),
            false,
            |_| -> io::Result<()> {
                if mode == "observer" && dir.join("child").exists() {
                    panic!("release observer abort fixture");
                }
                Ok(())
            },
            |event| -> io::Result<()> {
                fs::write(
                    dir.join(if event.parent().is_none() {
                        "root"
                    } else {
                        "child"
                    }),
                    event.pid().to_string(),
                )?;
                if mode == "guard" && event.parent().is_some() {
                    panic!("release guard abort fixture");
                }
                Ok(())
            },
        );
        panic!("abort fixture returned unexpectedly");
    }
    pub fn run() {
        // Only this probe and its own children inherit the disabled core limit.
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) }, 0);
        let args = std::env::args().collect::<Vec<_>>();
        if args.len() == 3 {
            aborting(&args[1], Path::new(&args[2]));
        }
        assert_eq!(args.len(), 1);
        let base = std::env::temp_dir().join(format!("elysium-guard-abort-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
        for mode in ["observer", "guard"] {
            let dir = base.join(mode);
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let output = package_command::capture(
                Command::new(std::env::current_exe().unwrap())
                    .arg(mode)
                    .arg(&dir),
                4096,
                Duration::from_secs(4),
                false,
            )
            .unwrap();
            assert_eq!(output.status.signal(), Some(libc::SIGABRT), "{mode}");
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains(&format!("release {mode} abort fixture"))
            );
            let root: u32 = fs::read_to_string(dir.join("root"))
                .unwrap()
                .parse()
                .unwrap();
            let child: u32 = fs::read_to_string(dir.join("child"))
                .unwrap()
                .parse()
                .unwrap();
            assert!(root > 1 && child > 1 && root != child);
            let deadline = Instant::now() + Duration::from_secs(2);
            while (!ended(root) || !ended(child)) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(2));
            }
            assert!(
                ended(root) && ended(child),
                "{mode}: tracees survived abort"
            );
            if mode == "guard" {
                assert!(!dir.join("marker").exists(), "child entered userspace");
            }
        }
        fs::remove_dir_all(&base).unwrap();
        println!(
            "{{\"status\":\"PASS\",\"panicStrategy\":\"abort\",\"checks\":2,\"observerAbortCleanup\":true,\"guardAbortCleanup\":true,\"guardChildUserspacePrevented\":true}}"
        );
    }
}
