//! Shared cleanup for changing or leaving a native multi-WAN policy.
//! All mutations join the same isolated network, firewall and mwan3 bundle.
use super::*;

const SAVED_METRIC: &str = "elysium_previous_metric";
pub(super) const WORLD_RULE: &str = "ely_world_v4";
pub(super) const IPV6_RULE: &str = "ely_default_v6";

// mwan3track pings the targets serially. A dead upstream with carrier
// still up must not stall for several rounds of four 4-second timeouts.
const TRACKING: [(&str, &str); 7] = [
    ("timeout", "1"),
    ("interval", "5"),
    ("failure_interval", "1"),
    ("recovery_interval", "1"),
    ("keep_failure_interval", "1"),
    ("down", "3"),
    ("up", "2"),
];
const TRACKING_OWNER: &str = "elysium_tracking_v1";

pub(super) fn set_tracking(changes: &mut Vec<UciMutation>, name: &str) {
    for (key, value) in TRACKING {
        changes.push(set_option(UciPackage::Mwan3, name, key, value, false));
    }
}

/// The native wan is an unowned interface. Change only the pinned factory
/// shape, without adopting the section or replacing custom timing options.
pub(super) fn factory_tracking(changes: &mut Vec<UciMutation>, mwan3: &[UciSection], enable: bool) {
    let Some(wan) = mwan3
        .iter()
        .find(|s| s.kind == "interface" && s.name == "wan" && !s.is_managed())
    else {
        return;
    };
    if enable {
        if wan.options.len() == 3
            && wan.lists.len() == 1
            && wan.option("enabled") == Some("1")
            && wan.option("family") == Some("ipv4")
            && wan.option("reliability") == Some("2")
            && wan.lists.get("track_ip").is_some_and(|ips| {
                ips == &["1.0.0.1", "1.1.1.1", "208.67.222.222", "208.67.220.220"]
            })
        {
            set_tracking(changes, "wan");
            changes.push(set_option(
                UciPackage::Mwan3,
                "wan",
                TRACKING_OWNER,
                "1",
                false,
            ));
        }
    } else if wan.option(TRACKING_OWNER) == Some("1") {
        for (key, value) in TRACKING.into_iter().chain([(TRACKING_OWNER, "1")]) {
            if wan.option(key) == Some(value) {
                changes.push(UciMutation::DeleteOption {
                    package: UciPackage::Mwan3,
                    section: "wan".into(),
                    option: key.into(),
                });
            }
        }
    }
}

pub(super) fn is_stock_https(section: &UciSection) -> bool {
    section.kind == "rule"
        && section.name == "https"
        && section.option("use_policy") == Some("balanced")
        && section.option("sticky") == Some("1")
        && section.option("dest_port") == Some("443")
        && section.option("proto") == Some("tcp")
        && section.options.len() == 4
        && section.lists.is_empty()
}

fn is_stock_ipv6(section: &UciSection) -> bool {
    section.kind == "rule"
        && section.name == "default_rule_v6"
        && section.option("use_policy") == Some("balanced")
        && section.option("family") == Some("ipv6")
        && section.option("dest_ip") == Some("::/0")
        && section.options.len() == 3
        && section.lists.is_empty()
}

pub(super) fn wan_option(name: &str, value: &str) -> UciMutation {
    set_option(UciPackage::Network, "wan", name, value, false)
}

pub(super) fn delete_wan_option(name: &str) -> UciMutation {
    UciMutation::DeleteOption {
        package: UciPackage::Network,
        section: "wan".into(),
        option: name.into(),
    }
}

pub(super) fn save_primary_metric(
    changes: &mut Vec<UciMutation>,
    wan: &UciSection,
) -> io::Result<()> {
    if wan.option(SAVED_METRIC).is_none() {
        let previous = wan.option("metric").unwrap_or("unset");
        if previous != "unset" && previous.parse::<u32>().is_err() {
            return Err(io::Error::other("unsupported primary WAN metric"));
        }
        changes.push(wan_option(SAVED_METRIC, previous));
    }
    Ok(())
}

pub(super) fn restore_primary_metric(
    changes: &mut Vec<UciMutation>,
    wan: &UciSection,
) -> io::Result<()> {
    if let Some(saved) = wan.option(SAVED_METRIC) {
        if saved == "unset" {
            if wan.option("metric").is_some() {
                changes.push(delete_wan_option("metric"));
            }
        } else if saved.parse::<u32>().is_ok() {
            changes.push(wan_option("metric", saved));
        } else {
            return Err(io::Error::other("invalid saved primary WAN metric"));
        }
        changes.push(delete_wan_option(SAVED_METRIC));
    }
    Ok(())
}

pub(super) struct ManagedConfig<'a> {
    pub(super) network: HashSet<&'a str>,
    pub(super) mwan3: HashSet<&'a str>,
    firewall: &'a [UciSection],
    zone: &'a UciSection,
}

impl<'a> ManagedConfig<'a> {
    pub(super) fn prepare(
        changes: &mut Vec<UciMutation>,
        network: &'a [UciSection],
        firewall: &'a [UciSection],
        mwan3: &'a [UciSection],
        roles: &[PlannedPortRole],
    ) -> Result<Self, MultiUplinkCandidateError> {
        let old_network = managed_sections(
            UciPackage::Network,
            network,
            &["interface", "rule"],
            is_managed_network_section,
        )?;
        let old_mwan3 = managed_sections(
            UciPackage::Mwan3,
            mwan3,
            &["interface", "member", "policy", "rule"],
            is_managed_mwan3_section,
        )?;
        let zone = find_wan_firewall_zone(firewall)?;
        if zone.options.contains_key("network") || zone.options.contains_key("device") {
            return Err(
                io::Error::other("WAN firewall associations must use named list entries").into(),
            );
        }
        // An independent interface must never become an accidental duplicate
        // session on a port assigned to Elysium.
        if network.iter().any(|section| {
            section.kind == "interface"
                && !matches!(section.name.as_str(), "wan" | "wan6")
                && !section.is_managed()
                && roles.iter().any(|role| {
                    role.role == PortRole::Wan
                        && section.option("device") == Some(role.kernel_name.as_str())
                })
        }) {
            return Err(io::Error::other(
                "a selected WAN port already belongs to another interface",
            )
            .into());
        }
        reconcile_lan_ports(changes, find_lan_bridge(network)?, roles)?;
        for section in &old_network {
            changes.push(delete_section(UciPackage::Network, &section.name));
            if section.kind != "interface" {
                continue;
            }
            let ppp_device = format!("pppoe-{}", section.name);
            for (key, value) in [
                ("network", section.name.as_str()),
                ("device", ppp_device.as_str()),
            ] {
                if zone.has(key, value) {
                    changes.push(list_mutation(
                        false,
                        UciPackage::Firewall,
                        &zone.reference,
                        key,
                        value,
                    ));
                }
            }
        }
        for section in &old_mwan3 {
            changes.push(delete_section(UciPackage::Mwan3, &section.name));
        }
        Ok(Self {
            network: old_network.iter().map(|s| s.name.as_str()).collect(),
            mwan3: old_mwan3.iter().map(|s| s.name.as_str()).collect(),
            zone,
            firewall,
        })
    }

    pub(super) fn protect_existing_routes(
        &self,
        changes: &mut Vec<UciMutation>,
        network: &[UciSection],
        mwan3: &[UciSection],
    ) -> Result<(), MultiUplinkCandidateError> {
        // World marks intercepted LAN packets before mwan3 adds its own
        // connection mark. Consult World's local table before mwan3's
        // 2000-series policy rules. No service or route is started here.
        ensure_target_is_available(UciPackage::Network, network, WORLD_RULE, &self.network)?;
        if network.iter().any(|s| {
            s.kind == "rule"
                && !s.is_managed()
                && s.option("priority").and_then(|v| v.parse::<u32>().ok()) == Some(900)
        }) {
            return Err(io::Error::other("LAN routing priority 900 is already in use").into());
        }
        changes.push(set_section(UciPackage::Network, WORLD_RULE, "rule"));
        append_ownership(changes, UciPackage::Network, WORLD_RULE);
        for (key, value) in [
            ("in", "lan"),
            ("priority", "900"),
            ("mark", "0x40000000/0x40000000"),
            ("lookup", "11011"),
        ] {
            changes.push(set_option(
                UciPackage::Network,
                WORLD_RULE,
                key,
                value,
                false,
            ));
        }

        // The stock IPv6 example targets a policy with no active IPv6
        // members. Keep native IPv6 routing, including the primary PD and
        // World, ahead of that example, without editing any foreign rule.
        let preserved = || {
            mwan3
                .iter()
                .filter(|s| !self.mwan3.contains(s.name.as_str()))
        };
        let Some(stock) = preserved().position(is_stock_ipv6) else {
            return Ok(());
        };
        ensure_target_is_available(UciPackage::Mwan3, mwan3, IPV6_RULE, &self.mwan3)?;
        let position = preserved()
            .position(is_stock_https)
            .map_or(stock, |https| https.min(stock));
        changes.push(set_section(UciPackage::Mwan3, IPV6_RULE, "rule"));
        append_ownership(changes, UciPackage::Mwan3, IPV6_RULE);
        for (key, value) in [
            ("family", "ipv6"),
            ("dest_ip", "::/0"),
            ("use_policy", "default"),
        ] {
            changes.push(set_option(UciPackage::Mwan3, IPV6_RULE, key, value, false));
        }
        changes.push(UciMutation::ReorderSection {
            package: UciPackage::Mwan3,
            section: IPV6_RULE.into(),
            position,
        });
        Ok(())
    }

    pub(super) fn attach_firewall(
        &self,
        changes: &mut Vec<UciMutation>,
        name: &str,
        connection: &UplinkConnection,
    ) -> Result<(), MultiUplinkCandidateError> {
        let ppp_device = format!("pppoe-{name}");
        for (key, value) in [("network", name), ("device", ppp_device.as_str())] {
            if key == "device" && !matches!(connection, UplinkConnection::Pppoe { .. }) {
                continue;
            }
            if self.zone.has(key, &format!("!{value}"))
                || self.firewall.iter().any(|other| {
                    other.kind == "zone"
                        && other.reference != self.zone.reference
                        && other.has(key, value)
                })
            {
                return Err(io::Error::other("WAN firewall ownership is ambiguous").into());
            }
            if self.network.contains(name) || !self.zone.has(key, value) {
                changes.push(list_mutation(
                    true,
                    UciPackage::Firewall,
                    &self.zone.reference,
                    key,
                    value,
                ));
            }
        }
        Ok(())
    }
}

impl UciSection {
    pub(super) fn has(&self, field: &str, value: &str) -> bool {
        self.lists
            .get(field)
            .is_some_and(|values| values.iter().any(|v| v == value))
            || self
                .option(field)
                .is_some_and(|values| values.split_whitespace().any(|v| v == value))
    }
}
