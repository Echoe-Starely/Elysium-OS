//! Before netifd starts, park secondary PPPoE sessions saved without a
//! successful check. Keep them visible and removable. Never grant permission
//! to start one implicitly, and never reload networking here.
use crate::network_role_recovery::{AtomicNetworkConfigFile, NetworkConfigTarget};
use crate::openwrt_multi_uplink_candidate::{UciSection, is_managed_line_name, parse_uci_sections};
use crate::openwrt_uci::{IsolatedUciConfig, require_committed_network};
use std::io::{self, Write};
use std::path::Path;
use std::process::Stdio;

const PARK: [(&str, &str); 5] = [
    ("auto", "0"),
    ("authfail", "1"),
    ("persist", "0"),
    ("maxfail", "1"),
    ("peerdns", "0"),
];

fn legacy_session(line: &UciSection) -> bool {
    line.kind == "interface"
        && is_managed_line_name(&line.name)
        && line.is_managed()
        && line.option("proto") == Some("pppoe")
        && matches!(
            line.option("elysium_session"),
            Some("2" | "3" | "4" | "5" | "6" | "7" | "8")
        )
        && line.option("elysium_guard") != Some("1")
}

// r1305 assigned metric 10 to the main WAN on a shared port. Restore the
// original before the first dial, so removing the parked sessions later
// does not change the live PPP interface. Leave mixed or custom plans alone.
fn restore_metric(sections: &mut [UciSection], batch: &mut String) {
    const SAVED: &str = "elysium_previous_metric";
    let Some(i) = sections.iter().position(|s| s.name == "wan") else {
        return;
    };
    let main = &sections[i];
    let Some(device) = main.option("device").filter(|s| !s.is_empty()) else {
        return;
    };
    if main.kind != "interface"
        || main.option("proto") != Some("pppoe")
        || main.option("metric") != Some("10")
        || main.is_managed()
        || !sections.iter().any(legacy_session)
        || sections.iter().enumerate().any(|(j, s)| {
            if i == j || s.kind != "interface" {
                return false;
            }
            match s.name.as_str() {
                "lan" | "loopback" => false,
                "wan6" => {
                    s.option("proto") != Some("dhcpv6")
                        || !matches!(s.option("device"), Some(d) if d == device || d == "@wan")
                }
                _ => !legacy_session(s) || s.option("device") != Some(device),
            }
        })
    {
        return;
    }
    let main = &mut sections[i];
    match main.option(SAVED) {
        Some("unset") => {
            batch.push_str("delete network.wan.metric\n");
            main.options.remove("metric");
        }
        Some(value) if value.parse::<u32>().is_ok() => {
            batch.push_str(&format!("set network.wan.metric='{value}'\n"));
            main.options.insert("metric".into(), value.into());
        }
        _ => return,
    }
    batch.push_str("delete network.wan.elysium_previous_metric\n");
    main.options.remove(SAVED);
}

fn plan(sections: &mut [UciSection]) -> io::Result<String> {
    let mut batch = String::new();
    restore_metric(sections, &mut batch);
    for i in 0..sections.len() {
        let line = &sections[i];
        if !legacy_session(line) {
            continue;
        }
        if sections.iter().filter(|s| s.name == line.name).count() != 1 {
            return Err(io::Error::other("ambiguous legacy PPPoE session"));
        }
        let line = &mut sections[i];
        for (option, value) in PARK {
            if line.option(option) != Some(value) {
                batch.push_str(&format!("set network.{}.{option}='{value}'\n", line.name));
                line.options.insert(option.into(), value.into());
            }
        }
    }
    if !batch.is_empty() {
        batch.push_str("commit network\n");
    }
    Ok(batch)
}

fn migrate() -> io::Result<()> {
    let path = Path::new("/etc/config/network");
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
        Ok(m) if !m.is_file() || m.len() > 1024 * 1024 => {
            return Err(io::Error::other("invalid network configuration"));
        }
        Ok(_) => (),
    }
    let mut target = AtomicNetworkConfigFile::new(path);
    let original = target.read()?;
    let mut expected =
        parse_uci_sections(std::str::from_utf8(&original).map_err(io::Error::other)?);
    let batch = plan(&mut expected)?;
    if batch.is_empty() {
        return Ok(());
    }

    let guard = crate::system_mutation::Exclusive::acquire()?;
    let check = || {
        guard.validate()?;
        super::require_private_network_file().map_err(io::Error::other)?;
        require_committed_network(Path::new("/etc/config"))
    };
    check()?;
    let staged = IsolatedUciConfig::new(&[("network", &original)])?;
    let script = staged.batch(&batch)?;
    let mut child = staged
        .command(Path::new("/sbin/uci"))
        .arg("batch")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let written = child
        .stdin
        .take()
        .expect("piped UCI input")
        .write_all(script.as_bytes());
    let status = child.wait()?;
    written?;
    let candidate = staged.read("network")?;
    if !status.success()
        || candidate.len() > 1024 * 1024
        || parse_uci_sections(std::str::from_utf8(&candidate).map_err(io::Error::other)?)
            != expected
    {
        return Err(io::Error::other("could not verify legacy PPPoE migration"));
    }
    check()?;
    if target.read()? != original {
        return Err(io::Error::other(
            "network changed during legacy PPPoE migration",
        ));
    }
    target.replace(&candidate)
}

pub(super) fn park_unverified() -> Result<(), String> {
    migrate().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    const WAN: &str = "config interface 'wan'\n option proto 'pppoe'\n option device 'eth0'\n option metric '10'\n";
    const SECOND: &str = "config interface 'ely_w002'\n option proto 'pppoe'\n option device 'eth0'\n option elysium_managed '1'\n option elysium_session '2'\n option username 'fixture'\n option password 'old fixture'\n";

    #[test]
    fn only_old_managed_secondary_sessions_are_parked_once() {
        let third = SECOND
            .replace("ely_w002", "ely_w003")
            .replace("session '2'", "session '8'");
        let mut sections = parse_uci_sections(&format!("{WAN}{SECOND}{third}"));
        let before = sections.clone();
        let batch = plan(&mut sections).unwrap();
        assert_eq!(batch.lines().count(), 11);
        assert!(batch.ends_with("commit network\n"));
        assert!(!batch.contains("fixture") && !batch.contains("network.wan."));
        assert!(before[0] == sections[0]);
        for line in &sections[1..] {
            for (key, value) in PARK {
                assert_eq!(line.option(key), Some(value));
            }
            assert_eq!(line.option("password"), Some("old fixture"));
            assert_eq!(line.option("elysium_guard"), None);
        }
        assert!(plan(&mut sections).unwrap().is_empty());
    }

    #[test]
    fn restore_primary_before_boot_for_legacy_same_port_only() {
        for (saved, expected) in [("unset", None), ("7", Some("7")), ("10", Some("10"))] {
            let mut sections = parse_uci_sections(&format!(
                "{WAN} option elysium_previous_metric '{saved}'\nconfig interface 'wan6'\n option proto 'dhcpv6'\n option device '@wan'\n{SECOND}"
            ));
            let batch = plan(&mut sections).unwrap();
            assert!(batch.contains("delete network.wan.elysium_previous_metric\n"));
            assert_eq!(sections[0].option("metric"), expected);
            assert_eq!(sections[0].option("elysium_previous_metric"), None);
            assert_eq!(sections[1].option("device"), Some("@wan"));
            assert_eq!(sections[2].option("auto"), Some("0"));
            assert!(plan(&mut sections).unwrap().is_empty());
        }
    }

    #[test]
    fn leave_primary_untouched_on_mixed_or_ambiguous_configurations() {
        let old = format!("{WAN} option elysium_previous_metric 'unset'\n");
        for config in [
            old.clone(),
            format!("{old}{SECOND} option elysium_guard '1'\n"),
            format!("{old}{}", SECOND.replace("eth0", "eth1")),
            format!(
                "{old}{SECOND}config interface 'ely_w003'\n option proto 'dhcp'\n option device 'eth1'\n option elysium_managed '1'\n"
            ),
            format!(
                "{old}{SECOND}config interface 'other'\n option proto 'pppoe'\n option device 'eth1'\n"
            ),
            format!("{}{SECOND}", old.replace("unset", "invalid")),
            format!("{}{SECOND}", old.replace("metric '10'", "metric '99'")),
        ] {
            let mut sections = parse_uci_sections(&config);
            let main = sections[0].clone();
            let batch = plan(&mut sections).unwrap();
            assert!(!batch.contains("network.wan."));
            assert!(main == sections[0]);
        }
    }

    #[test]
    fn ordinary_wans_guarded_and_unmanaged_interfaces_are_unchanged() {
        for other in [
            SECOND.replace("elysium_managed '1'", "elysium_managed '0'"),
            SECOND.replace("ely_w002", "user_wan"),
            SECOND.replace("elysium_session '2'", "metric '11'"),
            SECOND.replace("proto 'pppoe'", "proto 'dhcp'"),
            format!("{SECOND} option elysium_guard '1'\n"),
        ] {
            let mut sections = parse_uci_sections(&format!("{WAN}{other}"));
            let before = sections.clone();
            assert!(plan(&mut sections).unwrap().is_empty());
            assert!(before == sections);
        }
        let mut duplicate = parse_uci_sections(&format!("{WAN}{SECOND}{SECOND}"));
        assert!(plan(&mut duplicate).is_err());
    }
}
