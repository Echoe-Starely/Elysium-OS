use crate::contract::{PortAddressScope, PortAddresses, PortRole};
use serde_json::Value;
use std::net::IpAddr;
use std::path::Path;

pub(super) fn named<'a>(interfaces: &'a [Value], name: &str) -> Option<&'a Value> {
    interfaces
        .iter()
        .find(|s| s["interface"].as_str() == Some(name))
}

fn known_device(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        && name != "."
        && name != ".."
}

fn matches_port(device: &str, port: &str, net: &Path) -> bool {
    device == port
        || (known_device(device)
            && (net.join(device).join(format!("lower_{port}")).exists()
                || net.join(device).join("brif").join(port).exists()))
}

fn bound_to(status: &Value, port: &str, net: &Path) -> bool {
    ["device", "l3_device"]
        .iter()
        .filter_map(|k| status[*k].as_str())
        .any(|d| matches_port(d, port, net))
}

fn wan_interface(status: &Value) -> bool {
    let name = status["interface"].as_str().unwrap_or_default();
    name == "wan"
        || name == "wan6"
        || crate::openwrt_multi_uplink_candidate::is_managed_line_name(name)
        || rows(status, "route").any(|r| {
            r["mask"].as_u64() == Some(0) && matches!(r["target"].as_str(), Some("0.0.0.0" | "::"))
        })
}

fn rows<'a>(status: &'a Value, field: &str) -> impl Iterator<Item = &'a Value> {
    status[field].as_array().into_iter().flatten()
}

fn collect(entry: &Value, ipv6: bool, into: &mut Vec<String>) {
    if entry["valid"].as_u64() == Some(0) {
        return;
    }
    let Some(ip) = entry["address"]
        .as_str()
        .and_then(|ip| ip.parse::<IpAddr>().ok())
    else {
        return;
    };
    let Some(mask) = entry["mask"].as_u64() else {
        return;
    };
    if ip.is_ipv6() != ipv6 || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return;
    }
    match ip {
        IpAddr::V4(a) if a.is_link_local() || mask > 32 => return,
        IpAddr::V6(a) if a.is_unicast_link_local() || mask > 128 => return,
        _ => {}
    }
    let cidr = format!("{ip}/{mask}");
    if !into.contains(&cidr) {
        into.push(cidr);
    }
}

fn attached_ipv6(primary: &Value, candidate: &Value) -> bool {
    if candidate["proto"].as_str() != Some("dhcpv6") {
        return false;
    }
    let name = primary["interface"].as_str();
    if let Some(parent) = candidate["device"]
        .as_str()
        .and_then(|d| d.strip_prefix('@'))
    {
        return Some(parent) == name;
    }
    let l3 = primary["l3_device"]
        .as_str()
        .or_else(|| primary["device"].as_str());
    ["device", "l3_device"]
        .iter()
        .filter_map(|k| candidate[*k].as_str())
        .any(|d| !d.is_empty() && Some(d) == l3)
}

/// Only use the LAN address of the netifd interface whose device owns the port,
/// or an upstream on the same device. A LAN bridge member has no peer IP here.
pub(super) fn observe(
    port: &str,
    configured_role: PortRole,
    interfaces: &[Value],
    net: &Path,
) -> (PortRole, Option<PortAddresses>) {
    let lan = named(interfaces, "lan").filter(|s| bound_to(s, port, net));
    let mut candidates: Vec<&Value> = interfaces
        .iter()
        .filter(|s| {
            bound_to(s, port, net)
                && (wan_interface(s)
                    || (configured_role == PortRole::Wan && s["interface"] != "lan"))
        })
        .collect();
    // The DHCPv6 sibling is sometimes returned before its primary in ubus dump.
    // Retain a standalone DHCPv6 uplink if the device has no primary at all.
    if candidates.iter().any(|s| s["proto"] != "dhcpv6") {
        candidates.retain(|s| s["proto"] != "dhcpv6");
    }
    let (role, scope, primary) = if configured_role == PortRole::Lan
        || (lan.is_some() && configured_role != PortRole::Wan)
    {
        (PortRole::Lan, PortAddressScope::Lan, lan)
    } else if configured_role == PortRole::Wan || !candidates.is_empty() {
        let primary = match candidates.as_slice() {
            [one] => Some(*one),
            many if !many.is_empty()
                && many.iter().all(|s| {
                    s["proto"] == "pppoe"
                        && (s["interface"] == "wan"
                            || crate::openwrt_multi_uplink_candidate::is_managed_line_name(
                                s["interface"].as_str().unwrap_or_default(),
                            ))
                }) =>
            {
                many.iter().copied().min_by_key(|s| {
                    let name = s["interface"].as_str().unwrap_or_default();
                    (name != "wan", name)
                })
            }
            _ => None,
        };
        (PortRole::Wan, PortAddressScope::Wan, primary)
    } else {
        return (configured_role, None);
    };
    let Some(primary) = primary else {
        return (role, None);
    };
    let Some(name) = primary["interface"].as_str().filter(|s| !s.is_empty()) else {
        return (role, None);
    };
    let mut addresses = PortAddresses {
        interface_name: name.into(),
        device_name: ["l3_device", "device"]
            .iter()
            .filter_map(|k| primary[*k].as_str())
            .find(|d| known_device(d))
            .map(str::to_owned),
        scope,
        ipv4: Vec::new(),
        ipv6: Vec::new(),
        delegated_ipv6_prefixes: Vec::new(),
    };
    for status in std::iter::once(primary).chain(interfaces.iter().filter(|s| {
        role == PortRole::Wan && !std::ptr::eq(*s, primary) && attached_ipv6(primary, s)
    })) {
        if status["up"].as_bool() != Some(true) {
            continue;
        }
        for item in rows(status, "ipv4-address") {
            collect(item, false, &mut addresses.ipv4);
        }
        for item in rows(status, "ipv6-address") {
            collect(item, true, &mut addresses.ipv6);
        }
        if role == PortRole::Wan {
            for item in rows(status, "ipv6-prefix") {
                collect(item, true, &mut addresses.delegated_ipv6_prefixes);
            }
        } else {
            for assignment in rows(status, "ipv6-prefix-assignment") {
                if assignment["valid"].as_u64() != Some(0) {
                    collect(&assignment["local-address"], true, &mut addresses.ipv6);
                }
            }
        }
    }
    (role, Some(addresses))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pppoe_and_its_ipv6_sibling_are_joined_by_device_or_explicit_parent() {
        let primary = json!({"interface":"wan","up":true,"device":"eth0","l3_device":"pppoe-wan","proto":"pppoe",
            "ipv4-address":[{"address":"100.64.1.2","mask":32}],"ipv6-address":[{"address":"fe80::2","mask":128}]});
        let other = json!({"interface":"backup6","up":true,"device":"@backup","l3_device":"pppoe-backup","proto":"dhcpv6",
            "ipv6-address":[{"address":"2001:db8:999::1","mask":64}]});
        for device in ["pppoe-wan", "@wan"] {
            let v6 = json!({"interface":"wan6","up":true,"proto":"dhcpv6","device":device,
                "ipv6-address":[{"address":"2001:db8::5","mask":128},{"address":"2001:db8::5","mask":128}],
                "ipv6-prefix":[{"address":"2001:db8:1200::","mask":56},{"address":"2001:db8:2300::","mask":56,"valid":0}]});
            let (_, a) = observe(
                "eth0",
                PortRole::Wan,
                &[v6, other.clone(), primary.clone()],
                Path::new("absent"),
            );
            let a = a.unwrap();
            assert_eq!(a.interface_name, "wan");
            assert_eq!(a.device_name.as_deref(), Some("pppoe-wan"));
            assert_eq!(a.ipv4, ["100.64.1.2/32"]);
            assert_eq!(a.ipv6, ["2001:db8::5/128"]);
            assert_eq!(a.delegated_ipv6_prefixes, ["2001:db8:1200::/56"]);
        }
    }

    #[test]
    fn independent_wans_same_physical_dhcpv6_and_unplugged_port() {
        let entries = json!([
            {"interface":"wan6","up":true,"device":"eth0","proto":"dhcpv6","ipv6-prefix":[{"address":"2001:db8:100::","mask":56}]},
            {"interface":"wan","up":true,"device":"eth0","proto":"dhcp","ipv4-address":[{"address":"192.0.2.14","mask":24}]},
            {"interface":"ely_wan_002","up":true,"device":"eth3","proto":"dhcp","ipv4-address":[{"address":"198.51.100.3","mask":24}]},
            {"interface":"backup6","up":false,"device":"eth3","proto":"dhcpv6","ipv6-address":[{"address":"2001:db8:bad::1","mask":64}]}
        ]);
        let ifs = entries.as_array().unwrap();
        let net = Path::new("absent");
        let (_, first) = observe("eth0", PortRole::Wan, ifs, net);
        let first = first.unwrap();
        assert!(first.ipv6.is_empty());
        assert_eq!(first.delegated_ipv6_prefixes, ["2001:db8:100::/56"]);
        let (role, backup) = observe("eth3", PortRole::Unassigned, ifs, net);
        let backup = backup.unwrap();
        assert_eq!(role, PortRole::Wan);
        assert_eq!(backup.ipv4, ["198.51.100.3/24"]);
        assert!(backup.ipv6.is_empty() && backup.delegated_ipv6_prefixes.is_empty());
        assert!(observe("eth4", PortRole::Unassigned, ifs, net).1.is_none());
        assert!(observe("eth0", PortRole::Wan, &[], net).1.is_none());
    }

    #[test]
    fn bridge_members_share_only_the_lan_interface_local_addresses() {
        let temp = std::env::temp_dir().join(format!(
            "elysium-port-brif-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let members = temp.join("br-lan/brif");
        std::fs::create_dir_all(&members).unwrap();
        for port in ["eth1", "eth2"] {
            std::fs::create_dir(members.join(port)).unwrap();
        }
        let lan = json!({"interface":"lan","device":"br-lan","up":true,
            "ipv4-address":[{"address":"10.0.11.11","mask":24}],
            "ipv6-prefix-assignment":[{"address":"2001:db8:1200::","mask":64,
                "local-address":{"address":"2001:db8:1200::1","mask":64}}],
            "ipv6-address":[{"address":"fd12::1","mask":64},{"address":"not-an-address","mask":64},{"address":"fd00::bad","mask":155}]});
        for port in ["eth1", "eth2"] {
            let (role, a) = observe(
                port,
                PortRole::Unassigned,
                std::slice::from_ref(&lan),
                &temp,
            );
            assert_eq!(role, PortRole::Lan);
            let a = a.unwrap();
            assert!(matches!(a.scope, PortAddressScope::Lan));
            assert_eq!(a.ipv4, ["10.0.11.11/24"]);
            assert_eq!(a.ipv6, ["fd12::1/64", "2001:db8:1200::1/64"]);
            assert!(a.delegated_ipv6_prefixes.is_empty());
            std::fs::remove_dir(members.join(port)).unwrap();
        }
        std::fs::remove_dir(members).unwrap();
        std::fs::remove_dir(temp.join("br-lan")).unwrap();
        std::fs::remove_dir(temp).unwrap();
    }
}
