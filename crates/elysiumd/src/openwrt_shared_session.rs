//! Adding another netifd user of the same device via network reload makes
//! netifd cycle the carrier, even if the added interface has auto=0. Mirror
//! just the sibling and the managed policy rule at runtime instead.
use crate::openwrt_multi_uplink_candidate::{UciSection, is_managed_line_name, parse_uci_sections};
use std::{
    io,
    process::{Command, Stdio},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Change {
    Add,
    Remove(Vec<String>),
    Unchanged,
}

fn split(network: &[u8]) -> io::Result<(Vec<UciSection>, Vec<String>, bool)> {
    let mut config = parse_uci_sections(std::str::from_utf8(network).map_err(io::Error::other)?);
    let mut extras = Vec::new();
    let mut guarded = false;
    config.retain(|line| {
        if line.is_managed() {
            if line.kind == "interface"
                && is_managed_line_name(&line.name)
                && line.option("proto") == Some("pppoe")
                && line.option("elysium_session").is_some()
            {
                extras.push(line.name.clone());
                guarded |= line.option("elysium_guard") == Some("1");
                return false;
            }
            if line.kind == "rule" && line.name == "ely_world_v4" {
                return false;
            }
        }
        true
    });
    Ok((config, extras, guarded))
}

pub(super) fn change(before: &[u8], after: &[u8]) -> io::Result<Option<Change>> {
    if before == after {
        return Ok(Some(Change::Unchanged));
    }
    let (first, old, _) = split(before)?;
    let (last, new, guarded) = split(after)?;
    if guarded && new == ["ely_w002"] && old.is_empty() {
        if first != last {
            return Err(io::Error::other(
                "cannot change the primary during PPPoE admission",
            ));
        }
        return Ok(Some(Change::Add));
    }
    if !old.is_empty() && new.is_empty() && first == last {
        return Ok(Some(Change::Remove(old)));
    }
    Ok(None)
}

fn run(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

impl Change {
    pub(super) fn apply(self) -> io::Result<()> {
        let action = match self {
            Self::Unchanged => return Ok(()),
            // Admission starts the sibling only after firewall and policy setup.
            Self::Add => "add",
            Self::Remove(names) => {
                for name in names {
                    let obj = format!("network.interface.{name}");
                    if run("/bin/ubus", &["-t", "1", "call", &obj, "status"])
                        && !run("/bin/ubus", &["-t", "2", "call", &obj, "remove"])
                        && run("/bin/ubus", &["-t", "1", "call", &obj, "status"])
                    {
                        return Err(io::Error::other("could not remove the secondary session"));
                    }
                }
                "del"
            }
        };
        // Same exact selector as the persisted ely_world_v4 rule.
        if !run(
            "/sbin/ip",
            &[
                "-4",
                "rule",
                action,
                "pref",
                "900",
                "iif",
                "br-lan",
                "fwmark",
                "0x40000000/0x40000000",
                "lookup",
                "11011",
            ],
        ) && action == "add"
        {
            return Err(io::Error::other(
                "could not activate the LAN application route",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_known_delta_can_skip_network_reload() {
        let base = "config interface 'wan'\n option device 'eth0'\n option proto 'pppoe'\n";
        let added = format!(
            "{base}config interface 'ely_w002'\n option proto 'pppoe'\n option elysium_managed '1'\n option elysium_session '2'\n option elysium_guard '1'\nconfig rule 'ely_world_v4'\n option elysium_managed '1'\n"
        );
        assert_eq!(
            change(base.as_bytes(), added.as_bytes()).unwrap(),
            Some(Change::Add)
        );
        assert_eq!(
            change(added.as_bytes(), base.as_bytes()).unwrap(),
            Some(Change::Remove(vec!["ely_w002".into()]))
        );
        let edited = added.replace("eth0", "eth1");
        assert!(change(base.as_bytes(), edited.as_bytes()).is_err());
        assert!(
            change(base.as_bytes(), base.replace("eth0", "eth2").as_bytes())
                .unwrap()
                .is_none()
        );
    }
}
