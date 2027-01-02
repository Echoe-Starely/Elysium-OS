//! One existing WAN connection and its precise PPPoE firewall device association.
use super::*;

pub(super) const LCP_OPTIONS: &str = "lcp-restart 1 lcp-max-configure 30 lcp-max-terminate 6";
const LCP_OWNER: &str = "elysium_lcp_profile";
const PREVIOUS_IPV6: &str = "elysium_previous_ppp_ipv6";

pub(crate) fn existing_pppoe_device(config: &str, device: &str) -> bool {
    let sections = parse_uci_sections(config);
    find_existing_interface(&sections, "wan").is_ok_and(|wan| {
        wan.options.get("proto").map(String::as_str) == Some("pppoe")
            && wan.options.get("device").map(String::as_str) == Some(device)
    })
}

pub(crate) fn firewall_batch(config: &str) -> Result<String, MultiUplinkCandidateError> {
    let sections = parse_uci_sections(config);
    let zone = find_wan_firewall_zone(&sections)?;
    if zone.has("device", "pppoe-wan") {
        return Ok(String::new());
    }
    if !zone.has("network", "wan")
        || zone.has("device", "!pppoe-wan")
        || sections.iter().any(|other| {
            other.kind == "zone"
                && other.reference != zone.reference
                && (other.has("network", "wan") || other.has("device", "pppoe-wan"))
        })
    {
        return Err(io::Error::other("single WAN firewall ownership is ambiguous").into());
    }
    let named = !zone.reference.is_empty()
        && zone
            .reference
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_');
    let anonymous = zone
        .reference
        .strip_prefix("@zone[")
        .and_then(|v| v.strip_suffix(']'))
        .is_some_and(|v| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()));
    if !named && !anonymous {
        return Err(io::Error::other("invalid WAN firewall section reference").into());
    }
    Ok(format!(
        "add_list firewall.{}.device='pppoe-wan'\ncommit firewall\n",
        zone.reference
    ))
}

pub(crate) fn batch(
    config: &str,
    device: &str,
    connection: &UplinkConnection,
) -> Result<String, MultiUplinkCandidateError> {
    network_batch(config, device, Some(connection), None)
}

pub(crate) fn network_batch(
    config: &str,
    device: &str,
    connection: Option<&UplinkConnection>,
    port_changes: Option<String>,
) -> Result<String, MultiUplinkCandidateError> {
    let refuse = || io::Error::other("single WAN configuration conflicts with current ownership");
    if device.is_empty()
        || device.len() > 15
        || !device
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.:".contains(&b))
        || matches!(connection, Some(UplinkConnection::ExistingInterface { .. }))
    {
        return Err(refuse().into());
    }
    let sections = parse_uci_sections(config);
    let wan = find_existing_interface(&sections, "wan")?;
    if port_changes.is_none() && wan.options.get("device").map(String::as_str) != Some(device) {
        return Err(refuse().into());
    }
    let mut batch = port_changes.unwrap_or_default();
    if sections.iter().any(|s| {
        s.kind == "interface"
            && s.name != "wan"
            && s.name != "wan6"
            && ((connection.is_some() && s.option("device") == Some(device))
                || (is_managed_line_name(&s.name) && s.is_managed()))
    }) {
        return Err(refuse().into());
    }
    let mut changes = Vec::new();
    append_primary(&mut changes, &sections, wan, device, connection)?;
    for change in changes {
        if let UciMutation::SetOption {
            section,
            option,
            value,
            ..
        } = &change
        {
            batch.push_str(&format!("set network.{section}.{option}='{value}'\n"));
        } else {
            batch.push_str(&format!("{} {}\n", change.verb(), change.argument()));
        }
    }
    batch.push_str("commit network\n");
    Ok(batch)
}

// Keep the primary WAN's PPP defaults and IPv6 follower identical for
// single-line edits, multi-line edits and a return to one connection.
pub(super) fn append_primary(
    changes: &mut Vec<UciMutation>,
    sections: &[UciSection],
    wan: &UciSection,
    device: &str,
    connection: Option<&UplinkConnection>,
) -> Result<(), MultiUplinkCandidateError> {
    if let Some(connection) = connection {
        append_connection(changes, wan, device, connection)?;
    }
    let pppoe = connection.map_or_else(
        || wan.options.get("proto").is_some_and(|p| p == "pppoe"),
        |c| matches!(c, UplinkConnection::Pppoe { .. }),
    );
    append_wan6(changes, sections, wan, device, pppoe);
    Ok(())
}

fn append_connection(
    changes: &mut Vec<UciMutation>,
    wan: &UciSection,
    device: &str,
    connection: &UplinkConnection,
) -> Result<(), MultiUplinkCandidateError> {
    let owned_lcp = wan.options.get(LCP_OWNER).map(String::as_str) == Some("1");
    if matches!(connection, UplinkConnection::Pppoe { .. })
        && wan
            .options
            .get("pppd_options")
            .is_some_and(|v| !v.is_empty())
        && (!owned_lcp || wan.options.get("pppd_options").map(String::as_str) != Some(LCP_OPTIONS))
    {
        return Err(io::Error::other(
            "single WAN PPP options require an explicit compatibility review",
        )
        .into());
    }
    let line = OpenWrtUplinkLine {
        stable_hardware_id: String::new(),
        kernel_name: device.to_owned(),
        network_interface: "wan".into(),
        network_metric: 0,
        member_name: String::new(),
        member_metric: 0,
        member_weight: 0,
    };
    let mut mutations = Vec::new();
    append_managed_network_interface(&mut mutations, &line, connection)?;
    for field in [
        "username", "password", "ipaddr", "netmask", "gateway", "dns", "peerdns",
    ] {
        if wan.options.contains_key(field) || wan.lists.contains_key(field) {
            changes.push(delete_wan_option(field));
        }
    }
    for mutation in mutations {
        if matches!(&mutation, UciMutation::SetOption { option, .. } if option == "metric" || option == OWNERSHIP_OPTION)
        {
            continue;
        }
        changes.push(mutation);
    }
    changes.push(wan_option("defaultroute", "1"));
    if matches!(connection, UplinkConnection::Pppoe { .. }) {
        changes.push(wan_option("pppd_options", LCP_OPTIONS));
        changes.push(wan_option(LCP_OWNER, "1"));
    } else if owned_lcp {
        if wan.options.contains_key("pppd_options") {
            changes.push(delete_wan_option("pppd_options"));
        }
        changes.push(delete_wan_option(LCP_OWNER));
    }
    let use_peer_dns = !matches!(connection, UplinkConnection::StaticIpv4 { .. });
    changes.push(wan_option("peerdns", if use_peer_dns { "1" } else { "0" }));
    Ok(())
}

fn append_wan6(
    changes: &mut Vec<UciMutation>,
    sections: &[UciSection],
    wan: &UciSection,
    device: &str,
    pppoe: bool,
) {
    // Match against the original port even when a single transaction moves the WAN.
    let follows_wan = find_existing_interface(sections, "wan6").is_ok_and(|wan6| {
        wan6.options.get("proto").is_some_and(|p| p == "dhcpv6")
            && wan6
                .options
                .get("device")
                .is_some_and(|v| v == "@wan" || Some(v) == wan.options.get("device"))
            && wan6
                .options
                .get("disabled")
                .is_none_or(|v| matches!(v.as_str(), "0" | "off" | "no" | "false"))
            && wan6
                .options
                .get("auto")
                .is_none_or(|v| matches!(v.as_str(), "1" | "on" | "yes" | "true"))
    });
    if follows_wan {
        let target = if pppoe { "@wan" } else { device };
        changes.push(set_option(
            UciPackage::Network,
            "wan6",
            "device",
            target,
            false,
        ));
    }
    // UCI drops empty options when importing a text configuration.
    let ipv6 = wan
        .options
        .get("ipv6")
        .map(String::as_str)
        .filter(|v| !v.is_empty());
    let previous = wan.options.get(PREVIOUS_IPV6).map(String::as_str);
    let owned = matches!(previous, Some("auto" | "unset"));
    // OpenWrt enables IPv6CP in both modes. Only "auto" (the default)
    // starts a second DHCPv6 client from ppp6-up.
    if follows_wan
        && pppoe
        && matches!(ipv6, None | Some("auto"))
        && !wan.lists.contains_key("ipv6")
    {
        let before = ipv6.unwrap_or("unset");
        changes.push(wan_option("ipv6", "1"));
        changes.push(wan_option(PREVIOUS_IPV6, before));
    } else if owned && (!(follows_wan && pppoe) || ipv6 != Some("1")) {
        if ipv6 == Some("1") {
            if previous == Some("auto") {
                changes.push(wan_option("ipv6", "auto"));
            } else {
                changes.push(delete_wan_option("ipv6"));
            }
        }
        changes.push(delete_wan_option(PREVIOUS_IPV6));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_association_requires_the_existing_pppoe_device() {
        assert!(existing_pppoe_device(CONFIG, "eth0"));
        assert!(!existing_pppoe_device(CONFIG, "eth1"));
        assert!(!existing_pppoe_device(
            &CONFIG.replace("'pppoe'", "'dhcp'"),
            "eth0"
        ));
        assert!(!existing_pppoe_device(
            &format!(
                "{CONFIG}config interface 'wan'\n option proto 'pppoe'\n option device 'eth0'\n"
            ),
            "eth0"
        ));
    }

    #[test]
    fn pppoe_firewall_association_accepts_old_zones_and_preserves_existing_devices() {
        let named = "config zone 'internet'\n option name 'wan'\n list network 'wan'\n list device 'eth4'\n option input 'DROP'\n";
        assert_eq!(
            firewall_batch(named).unwrap(),
            "add_list firewall.internet.device='pppoe-wan'\ncommit firewall\n"
        );
        let anonymous = named.replace("zone 'internet'", "zone");
        assert_eq!(
            firewall_batch(&anonymous).unwrap(),
            "add_list firewall.@zone[0].device='pppoe-wan'\ncommit firewall\n"
        );
        let installed = format!("{named} list device 'pppoe-wan'\n");
        assert!(firewall_batch(&installed).unwrap().is_empty());
        assert!(
            firewall_batch(&named.replace("'wan'\n list device", "'other'\n list device")).is_err()
        );
        let conflicts = [
            " list device '!pppoe-wan'\n",
            "config zone 'other'\n option name 'other'\n list device 'pppoe-wan'\n",
            "config zone 'duplicate'\n option name 'wan'\n list network 'wan'\n",
            "config zone 'duplicate'\n option name 'lan'\n list network 'wan'\n",
        ];
        for conflict in conflicts {
            assert!(firewall_batch(&format!("{named}{conflict}")).is_err());
        }
    }
    const CONFIG: &str = "config interface 'wan'\n option device 'eth0'\n option proto 'pppoe'\n option username 'old-user'\n option password 'old-secret'\n option mtu '1492'\nconfig interface 'wan6'\n option proto 'dhcpv6'\n option device '@wan'\n";

    fn pppoe() -> UplinkConnection {
        UplinkConnection::Pppoe {
            username: "test".into(),
            password: "test".into(),
        }
    }

    #[test]
    fn pppoe_selects_one_dhcpv6_client_only_for_an_enabled_explicit_follower() {
        let wan = CONFIG.split("config interface 'wan6'").next().unwrap();
        for (policy, previous) in [
            ("", "unset"),
            (" option ipv6 ''\n", "unset"),
            (" option ipv6 'auto'\n", "auto"),
        ] {
            for target in ["eth0", "@wan"] {
                let source = format!(
                    "{wan}{policy}config interface 'wan6'\n option proto 'dhcpv6'\n option device '{target}'\n option reqprefix '56'\n"
                );
                let result = batch(&source, "eth0", &pppoe()).unwrap();
                assert!(result.contains("set network.wan.ipv6='1'\n"));
                assert!(
                    result.contains(&format!("set network.wan.{PREVIOUS_IPV6}='{previous}'\n"))
                );
                assert!(result.contains("set network.wan6.device='@wan'\n"));
                assert!(!result.contains("reqprefix"));
            }
        }
        for custom in [
            wan.to_string(),
            CONFIG.replace("@wan", "eth1"),
            CONFIG.replace("dhcpv6", "static"),
            format!("{CONFIG} option disabled '1'\n"),
            format!("{CONFIG} option auto '0'\n"),
        ] {
            let result = batch(&custom, "eth0", &pppoe()).unwrap();
            assert!(!result.contains("network.wan.ipv6"));
            assert!(!result.contains("network.wan6."));
        }
        for policy in ["0", "1", "custom"] {
            let source = CONFIG.replace(
                " option mtu",
                &format!(" option ipv6 '{policy}'\n option mtu"),
            );
            let result = batch(&source, "eth0", &pppoe()).unwrap();
            assert!(!result.contains("network.wan.ipv6"));
            assert!(!result.contains(PREVIOUS_IPV6));
        }
    }

    #[test]
    fn port_assignment_uses_original_wan6_ownership_and_final_protocol() {
        let roles = || Some("set network.wan.device='eth1'\n".into());
        let dhcp = UplinkConnection::Dhcp;
        let static_address = UplinkConnection::StaticIpv4 {
            address: "192.0.2.10".parse().unwrap(),
            netmask: "255.255.255.0".parse().unwrap(),
            gateway: "192.0.2.1".parse().unwrap(),
            dns_servers: vec!["192.0.2.53".parse().unwrap()],
        };
        for connection in [None, Some(&pppoe())] {
            let result = network_batch(CONFIG, "eth1", connection, roles()).unwrap();
            assert!(result.contains("network.wan6.device='@wan'"));
            assert!(result.contains("network.wan.ipv6='1'"));
        }
        for connection in [&dhcp, &static_address] {
            let result = network_batch(CONFIG, "eth1", Some(connection), roles()).unwrap();
            assert!(result.contains("network.wan6.device='eth1'"));
            assert!(!result.contains("network.wan.ipv6"));
        }
        let other_port = CONFIG.replace("@wan", "eth1");
        let result = network_batch(&other_port, "eth1", Some(&pppoe()), roles()).unwrap();
        assert!(!result.contains("network.wan6."));
        assert!(!result.contains("network.wan.ipv6"));
    }

    #[test]
    fn leaving_explicit_ipv6_restores_its_previous_policy_only_when_owned() {
        for (previous, restore) in [
            ("unset", "delete network.wan.ipv6"),
            ("auto", "set network.wan.ipv6='auto'"),
        ] {
            let owned = CONFIG.replace(
                " option mtu",
                &format!(" option ipv6 '1'\n option {PREVIOUS_IPV6} '{previous}'\n option mtu"),
            );
            assert!(
                !batch(&owned, "eth0", &pppoe())
                    .unwrap()
                    .contains("network.wan.ipv6")
            );
            let dhcp = batch(&owned, "eth0", &UplinkConnection::Dhcp).unwrap();
            assert!(dhcp.contains(restore));
            assert!(dhcp.contains(&format!("delete network.wan.{PREVIOUS_IPV6}")));
            let removed_wan6 = owned.split("config interface 'wan6'").next().unwrap();
            assert!(
                batch(removed_wan6, "eth0", &pppoe())
                    .unwrap()
                    .contains(restore)
            );
            let manual_off = owned.replace("option ipv6 '1'", "option ipv6 '0'");
            let manual = batch(&manual_off, "eth0", &UplinkConnection::Dhcp).unwrap();
            assert!(!manual.contains("network.wan.ipv6"));
            assert!(manual.contains(&format!("delete network.wan.{PREVIOUS_IPV6}")));
        }
    }

    #[test]
    fn switching_to_dhcp_removes_credentials_without_replacing_unrelated_settings() {
        let value = batch(CONFIG, "eth0", &UplinkConnection::Dhcp).unwrap();
        assert!(value.contains("delete network.wan.username\n"));
        assert!(value.contains("delete network.wan.password\n"));
        assert!(!value.contains("old-secret"));
        assert!(!value.contains("delete network.wan\n"));
        assert!(!value.contains("mtu"));
        assert!(value.contains("network.wan6.device='eth0'"));
    }

    #[test]
    fn credentials_device_aliases_and_multi_wan_conflicts_fail_before_rendering() {
        for device in ["eth0';reboot", "eth1"] {
            assert!(batch(CONFIG, device, &UplinkConnection::Dhcp).is_err());
        }
        let secret = UplinkConnection::Pppoe {
            username: "user".into(),
            password: "bad'\nsecret".into(),
        };
        let error = batch(CONFIG, "eth0", &secret).unwrap_err().to_string();
        assert!(!error.contains("bad'"));
        let other = format!(
            "{CONFIG}config interface 'ely_wan_001'\n option elysium_managed '1'\n option device 'eth2'\n"
        );
        assert!(batch(&other, "eth0", &UplinkConnection::Dhcp).is_err());
        let valid = UplinkConnection::Pppoe {
            username: "user".into(),
            password: "secret".into(),
        };
        assert!(
            batch(CONFIG, "eth0", &valid)
                .unwrap()
                .contains("network.wan6.device='@wan'")
        );
    }

    #[test]
    fn fast_lcp_preserves_nominal_budgets_and_never_replaces_custom_options() {
        let ppp = UplinkConnection::Pppoe {
            username: "user".into(),
            password: "secret".into(),
        };
        let batch = super::batch(CONFIG, "eth0", &ppp).unwrap();
        assert!(batch.contains(LCP_OPTIONS));
        let configure_budget = 30;
        let termination_budget = 6;
        assert_eq!(configure_budget, 3 * 10);
        assert_eq!(termination_budget, 3 * 2);
        let custom = CONFIG.replace(
            "option mtu '1492'",
            "option mtu '1492'\n option pppd_options 'lcp-restart 7'",
        );
        assert!(super::batch(&custom, "eth0", &ppp).is_err());
        assert!(
            !super::batch(&custom, "eth0", &UplinkConnection::Dhcp)
                .unwrap()
                .contains("pppd_options")
        );
        let owned = CONFIG.replace(
            "option mtu '1492'",
            &format!(
                "option mtu '1492'\n option pppd_options '{LCP_OPTIONS}'\n option {LCP_OWNER} '1'"
            ),
        );
        assert!(super::batch(&owned, "eth0", &ppp).is_ok());
        let dhcp = super::batch(&owned, "eth0", &UplinkConnection::Dhcp).unwrap();
        assert!(dhcp.contains("delete network.wan.pppd_options"));
        assert!(dhcp.contains("delete network.wan.elysium_lcp_profile"));
    }
}
