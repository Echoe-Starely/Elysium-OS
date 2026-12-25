//! Fixed names for non-shell BusyBox helpers, after original image/root checks.
//! This does not approve every operand, builtin, or same-shell operation.
use sha2::{Digest, Sha256};
use std::io;
const NAMES: &[&str] = &[
    "[", "awk", "basename", "cat", "chmod", "chown", "cp", "cut", "date", "dd", "dirname", "echo",
    "expr", "false", "flock", "grep", "head", "id", "ln", "ls", "mkdir", "mktemp", "mv", "printf",
    "readlink", "rm", "rmdir", "sed", "sleep", "sort", "stat", "sync", "tail", "tee", "test",
    "touch", "tr", "true", "uname", "uniq", "wc",
];
fn invalid() -> io::Error {
    io::Error::other("candidate helper applet refused")
}
pub(super) fn digest() -> String {
    let policy = serde_json::json!({"scope":"fixedBusyboxHelperNamesAndProgramSourcesOnly","applets":NAMES,"flockOperands":[["1000"],["-n","1000"]],"programSources":{"awk":{"inlineOptions":"Fve","refusedOptions":"fE"},"sed":{"flags":"nrE","inlineOptions":"e","optionalSuffix":"i","refusedOptions":"f"}},"unknownProgramOptionsRefused":true});
    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&policy).expect("fixed helper policy"))
    )
}
pub(super) fn select(args: &[Vec<u8>]) -> io::Result<String> {
    let original = args.first().ok_or_else(invalid)?;
    let mut name = original.rsplit(|b| *b == b'/').next().ok_or_else(invalid)?;
    let mut operands = 1;
    if original.starts_with(b"-") || name.is_empty() {
        return Err(invalid());
    }
    if name == b"busybox" {
        let index = if args.get(1).map(Vec::as_slice) == Some(b"--") {
            2
        } else {
            1
        };
        name = args.get(index).map(Vec::as_slice).ok_or_else(invalid)?;
        operands = index + 1;
    }
    if name.len() > 32
        || name.is_empty()
        || !name
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-[".contains(b))
    {
        return Err(invalid());
    }
    let name = std::str::from_utf8(name).map_err(|_| invalid())?;
    if !NAMES.contains(&name) {
        return Err(io::Error::other(format!(
            "candidate helper applet refused: {name}"
        )));
    }
    if name == "flock"
        && args[operands..] != [b"1000".to_vec()]
        && args[operands..] != [b"-n".to_vec(), b"1000".to_vec()]
    {
        return Err(invalid());
    }
    program_sources(name, &args[operands..])?;
    Ok(name.into())
}
// Parse only the frozen tools' option boundary, never their program language.
// Option operands can start with '-' and must not become another option.
fn program_sources(name: &str, args: &[Vec<u8>]) -> io::Result<()> {
    if !["awk", "sed"].contains(&name) {
        return Ok(());
    }
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        if arg == b"--" {
            return Ok(());
        }
        if arg == b"-" || !arg.starts_with(b"-") {
            index += 1;
            continue;
        }
        if arg.starts_with(b"--") {
            return Err(io::Error::other(
                "candidate helper program-file source refused",
            ));
        }
        let mut option = 1;
        while option < arg.len() {
            let flag = arg[option];
            if flag == b'f' || (name == "awk" && flag == b'E') {
                return Err(io::Error::other(
                    "candidate helper program-file source refused",
                ));
            }
            let operand = flag == b'e' || (name == "awk" && b"Fv".contains(&flag));
            if operand {
                if option + 1 == arg.len() {
                    index += 1;
                    if args.get(index).is_none() {
                        return Err(invalid());
                    }
                }
                break;
            }
            if name == "sed" && flag == b'i' {
                break;
            }
            if name != "sed" || !b"nrE".contains(&flag) {
                return Err(invalid());
            }
            option += 1;
        }
        index += 1;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn args(values: &[&str]) -> Vec<Vec<u8>> {
        values.iter().map(|s| s.as_bytes().to_vec()).collect()
    }
    #[test]
    #[ignore = "requires disposable frozen OpenWrt BusyBox"]
    fn frozen_program_files_refuse_awk_and_sed_sources_before_output() {
        use std::{fs, os::unix::process::CommandExt, process::Command, time::Duration};
        assert!(std::path::Path::new("/etc/openwrt_release").is_file());
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read("/bin/busybox").unwrap())),
            "9419742a368266c5d4a62f8f770f8021f1477ac9b44f0f0712d59cab6db7dd74"
        );
        let root =
            std::env::temp_dir().join(format!("elysium-program-source-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        struct Root(std::path::PathBuf);
        impl Drop for Root {
            fn drop(&mut self) {
                fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let root = Root(root);
        let input = root.0.join("input");
        fs::write(&input, b"fixture\n").unwrap();
        for (name, option, program) in [
            ("awk", "-f", "BEGIN { print \"PROGRAM-SOURCE-BODY\" }"),
            ("awk", "-E", "BEGIN { print \"PROGRAM-SOURCE-BODY\" }"),
            ("sed", "-f", "1i PROGRAM-SOURCE-BODY\n"),
        ] {
            let path = root.0.join("program");
            fs::write(&path, program).unwrap();
            let make = || {
                let mut command = Command::new("/bin/busybox");
                command.arg0(name).arg(option).arg(&path).arg(&input);
                command
            };
            let control = crate::package_command::capture_guarded(
                make(),
                1024,
                Duration::from_secs(3),
                false,
                |_| Ok(()),
            )
            .unwrap();
            assert!(control.status.success());
            assert!(
                control
                    .stdout
                    .windows(b"PROGRAM-SOURCE-BODY".len())
                    .any(|w| w == b"PROGRAM-SOURCE-BODY")
            );
            let mut stops = 0;
            let error = crate::package_command::capture_guarded(
                make(),
                1024,
                Duration::from_secs(3),
                false,
                |event| {
                    stops += 1;
                    assert_eq!(
                        super::super::hash(event.executable())?,
                        "9419742a368266c5d4a62f8f770f8021f1477ac9b44f0f0712d59cab6db7dd74"
                    );
                    select(&super::super::fields(event.pid(), "cmdline")?).map(|_| ())
                },
            )
            .unwrap_err();
            assert_eq!(stops, 1);
            assert!(matches!(
                error.failure,
                crate::package_command::Failure::Io(_)
            ));
            assert!(error.stdout.is_empty() && error.stderr.is_empty());
        }
    }
    #[test]
    fn helper_applets_accept_fixed_names_and_preserve_data_operands() {
        assert_eq!(NAMES.len(), 41);
        assert!(NAMES.windows(2).all(|w| w[0] < w[1]));
        for name in NAMES {
            if *name == "flock" {
                continue;
            }
            for prefix in ["", "/bin/", "/usr/bin/"] {
                assert_eq!(
                    select(&args(&[&format!("{prefix}{name}"), "--", "-c", "", "sh"])).unwrap(),
                    *name
                );
            }
            assert_eq!(
                select(&args(&["/bin/busybox", name, "data"])).unwrap(),
                *name
            );
            assert_eq!(
                select(&args(&["busybox", "--", name, "data"])).unwrap(),
                *name
            );
        }
        assert_eq!(digest().len(), 64);
    }
    #[test]
    fn helper_flock_only_accepts_frozen_procd_descriptor_and_never_a_command() {
        for prefix in [
            vec!["flock"],
            vec!["/usr/bin/flock"],
            vec!["busybox", "flock"],
            vec!["busybox", "--", "flock"],
        ] {
            for operands in [vec!["1000"], vec!["-n", "1000"]] {
                let mut values = prefix.clone();
                values.extend(operands);
                assert_eq!(select(&args(&values)).unwrap(), "flock");
            }
            for operands in [
                vec![],
                vec!["1001"],
                vec!["01000"],
                vec!["+1000"],
                vec!["1000", "sh"],
                vec!["-n", "1000", "sh"],
                vec!["/tmp/lock", "sh"],
                vec!["-c", "true"],
                vec!["-u", "1000"],
                vec!["--", "1000"],
            ] {
                let mut values = prefix.clone();
                values.extend(operands);
                assert!(select(&args(&values)).is_err(), "{values:?}");
            }
        }
    }
    #[test]
    fn program_sources_reject_file_options_in_clusters_late_options_and_multicall_forms() {
        for (name, values) in [
            ("awk", vec!["-f", "/tmp/code"]),
            ("awk", vec!["-f/tmp/code"]),
            ("awk", vec!["-E/tmp/code"]),
            ("awk", vec!["-E", "/tmp/code"]),
            ("awk", vec!["BEGIN{}", "-f", "/tmp/code"]),
            ("awk", vec!["-vfoo=bar", "-f/tmp/code"]),
            ("awk", vec!["--file=/tmp/code"]),
            ("awk", vec!["-W", "file=/tmp/code"]),
            ("sed", vec!["-f", "/tmp/code"]),
            ("sed", vec!["-nf/tmp/code"]),
            ("sed", vec!["-nrf", "/tmp/code"]),
            ("sed", vec!["s/a/b/", "-f/tmp/code"]),
            ("sed", vec!["-e", "s/a/b/", "--file=/tmp/code"]),
            ("sed", vec!["-z"]),
            ("sed", vec!["-e"]),
            ("awk", vec!["-F"]),
            ("awk", vec!["-v"]),
        ] {
            let mut direct = vec![name];
            direct.extend(values.clone());
            assert!(select(&args(&direct)).is_err(), "{direct:?}");
            let mut multi = vec!["busybox", "--", name];
            multi.extend(values);
            assert!(select(&args(&multi)).is_err(), "{multi:?}");
        }
        for (name, values) in [
            ("sed", vec!["-ne", "s/a/f/p", "/tmp/input"]),
            ("sed", vec!["-nrE", "s/a/b/", "input"]),
            ("sed", vec!["-e-f", "input"]),
            ("sed", vec!["-e", "-f", "input"]),
            ("sed", vec!["-if", "s/a/b/", "input"]),
            ("sed", vec!["--", "-f", "input"]),
            (
                "awk",
                vec!["-Ff", "-v", "value=-f", "-e", "BEGIN {print 1}"],
            ),
            ("awk", vec!["-F", "-f", "BEGIN {print 1}"]),
            ("awk", vec!["--", "-f"]),
        ] {
            let mut values0 = vec![name];
            values0.extend(values);
            assert_eq!(select(&args(&values0)).unwrap(), name, "{values0:?}");
        }
    }
    #[test]
    fn program_file_options_are_rejected_at_actual_exec_before_userspace() {
        use std::{os::unix::process::CommandExt, process::Command, time::Duration};
        for name in ["awk", "sed"] {
            let mut command = Command::new("/bin/sh");
            command.arg0(name).args(["-f", "/tmp/program-file-fixture"]);
            let mut checks = 0;
            let error = crate::package_command::capture_guarded(
                command,
                1024,
                Duration::from_secs(3),
                false,
                |event| {
                    checks += 1;
                    select(&super::super::fields(event.pid(), "cmdline")?).map(|_| ())
                },
            )
            .unwrap_err();
            assert_eq!(checks, 1);
            assert!(error.stdout.is_empty() && error.stderr.is_empty());
            assert!(matches!(
                error.failure,
                crate::package_command::Failure::Io(_)
            ));
        }
    }
    #[test]
    fn helper_applets_refuse_unlisted_launchers_management_network_and_aliases() {
        for values in [
            vec![],
            vec![""],
            vec!["-grep"],
            vec!["busybox"],
            vec!["busybox", "--"],
            vec!["busybox", "--list"],
            vec!["busybox-extra", "cat"],
            vec!["busybox", "/bin/cat"],
            vec!["busybox", "--", "--", "cat"],
            vec!["unknown"],
            vec!["CAT"],
            vec!["cat\n"],
            vec!["\u{fffd}"],
        ] {
            assert!(select(&args(&values)).is_err(), "{values:?}");
        }
        for name in [
            "sh",
            "ash",
            "bash",
            "hush",
            "env",
            "find",
            "xargs",
            "chroot",
            "su",
            "setpriv",
            "run-parts",
            "mount",
            "umount",
            "reboot",
            "poweroff",
            "insmod",
            "modprobe",
            "ip",
            "ifconfig",
            "route",
            "nc",
            "wget",
            "telnet",
            "udhcpc",
            "kill",
            "killall",
        ] {
            assert!(select(&args(&[name, "operand"])).is_err(), "{name}");
            assert!(
                select(&args(&["busybox", name, "operand"])).is_err(),
                "multicall {name}"
            );
        }
    }
    #[test]
    fn helper_applets_actual_exec_refuses_unknown_name_before_body_output() {
        use std::{os::unix::process::CommandExt, process::Command, time::Duration};
        let mut command = Command::new("/bin/sh");
        command
            .arg0("mount")
            .args(["-c", "printf 'UNLISTED-HELPER-BODY\\n'"]);
        let mut checks = 0;
        let result = crate::package_command::capture_guarded(
            command,
            1024,
            Duration::from_secs(3),
            false,
            |event| {
                checks += 1;
                let args = super::super::fields(event.pid(), "cmdline")?;
                select(&args).map(|_| ())
            },
        );
        let error = result.unwrap_err();
        assert_eq!(checks, 1);
        assert!(error.stdout.is_empty() && error.stderr.is_empty());
        assert!(matches!(
            error.failure,
            crate::package_command::Failure::Io(_)
        ));
    }

    // Dedicated frozen OpenWrt proof; integrate only after current checkpoint commit.
    #[test]
    #[ignore = "requires disposable frozen OpenWrt BusyBox"]
    fn frozen_awk_command_chains_refuse_unapproved_shell_before_output() {
        use std::{fs, os::unix::process::CommandExt, process::Command, time::Duration};
        assert!(std::path::Path::new("/etc/openwrt_release").is_file());
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read("/bin/busybox").unwrap())),
            "9419742a368266c5d4a62f8f770f8021f1477ac9b44f0f0712d59cab6db7dd74"
        );
        for script in [
            "BEGIN { system(\"printf CHAIN-SHOULD-NOT-PRINT\") }",
            "BEGIN { print \"CHAIN-SHOULD-NOT-PRINT\" | \"cat\"; close(\"cat\") }",
        ] {
            let mut command = Command::new("/bin/busybox");
            command.arg0("awk").arg(script);
            let mut stops = 0;
            let result = crate::package_command::capture_guarded(
                command,
                1024,
                Duration::from_secs(3),
                false,
                |event| {
                    stops += 1;
                    let args = super::super::fields(event.pid(), "cmdline")?;
                    assert_eq!(
                        super::super::hash(event.executable())?,
                        "9419742a368266c5d4a62f8f770f8021f1477ac9b44f0f0712d59cab6db7dd74"
                    );
                    if stops == 1 {
                        assert_eq!(select(&args)?, "awk");
                        Ok(())
                    } else {
                        assert_eq!(stops, 2);
                        assert_eq!(args.get(1).map(Vec::as_slice), Some(b"-c".as_slice()));
                        super::super::helper_shell_entry(&args).map(|_| ())
                    }
                },
            );
            let error = result.unwrap_err();
            assert_eq!(stops, 2);
            assert!(matches!(
                error.failure,
                crate::package_command::Failure::Io(_)
            ));
            assert!(error.stdout.is_empty());
            assert!(
                !error
                    .stderr
                    .windows(b"CHAIN-SHOULD-NOT-PRINT".len())
                    .any(|w| w == b"CHAIN-SHOULD-NOT-PRINT")
            );
        }
    }
}
