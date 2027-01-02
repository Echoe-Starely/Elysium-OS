//! Map physical role assignments and PPPoE slots to private netifd profiles.
//! Only interface bindings and routing weights cross the read API.
use crate::contract::PortRole;
use crate::network_control::{
    RequestedMultiUplinkPolicy as Policy, RequestedUplinkConnection as Request,
    RequestedUplinkConnectionProfile, RequestedWeightedUplink,
};
use crate::network_ports::PlannedPortRole;
use crate::openwrt_multi_uplink_candidate::{
    UciSection, UplinkConnection as Connection, UplinkConnectionProfile as Profile,
    is_managed_line_name, parse_uci_sections,
};
use std::collections::HashSet;
use std::io::Read;

const INVALID: &str = "the saved WAN configuration does not match this line; refresh and try again";

pub(crate) fn session_number(physical: &str, id: &str) -> Option<u8> {
    match id.strip_prefix(physical)?.as_bytes() {
        [b'#', n @ b'2'..=b'8'] => Some(n - b'0'),
        _ => None,
    }
}

fn read_sections(path: &str) -> Result<Vec<UciSection>, String> {
    let mut options = std::fs::File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(|_| INVALID)?;
    let meta = file.metadata().map_err(|_| INVALID)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(INVALID.into());
        }
    }
    if !meta.is_file() {
        return Err(INVALID.into());
    }
    let mut config = String::new();
    file.take(1_048_577)
        .read_to_string(&mut config)
        .map_err(|_| INVALID)?;
    if config.len() > 1_048_576 {
        return Err(INVALID.into());
    }
    Ok(parse_uci_sections(&config))
}

pub(crate) struct SavedNetwork(Vec<UciSection>);

fn native_wan(section: &UciSection) -> bool {
    section.kind == "interface"
        && (section.name == "wan" || (section.is_managed() && is_managed_line_name(&section.name)))
}

pub(crate) struct Binding {
    pub id: String,
    pub kernel: String,
    pub interface: String,
    pub proto: String,
}

impl SavedNetwork {
    #[cfg(test)]
    pub fn fixture(text: &str) -> Self {
        Self(parse_uci_sections(text))
    }
    pub fn read() -> Result<Self, String> {
        read_sections("/etc/config/network").map(Self)
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn probe_login(&self, device: &str) -> Result<(&str, &str), String> {
        let mut lines = self.0.iter().filter(|s| native_wan(s));
        let line = lines.next().ok_or(INVALID)?;
        if lines.next().is_some()
            || line.name != "wan"
            || line.option("device") != Some(device)
            || line.option("proto") != Some("pppoe")
        {
            return Err(INVALID.into());
        }
        Ok((
            line.option("username").ok_or(INVALID)?,
            line.option("password").ok_or(INVALID)?,
        ))
    }

    pub fn has_multi(&self) -> bool {
        self.0.iter().any(|s| native_wan(s) && s.name != "wan")
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn guarded_sibling(&self) -> bool {
        let mut lines = self.0.iter().filter(|s| native_wan(s));
        let (Some(a), Some(b), None) = (lines.next(), lines.next(), lines.next()) else {
            return false;
        };
        let (main, extra) = if a.name == "wan" { (a, b) } else { (b, a) };
        main.name == "wan"
            && extra.name == "ely_w002"
            && extra.is_managed()
            && main.option("proto") == Some("pppoe")
            && extra.option("proto") == Some("pppoe")
            && extra.option("elysium_session") == Some("2")
            && extra.option("elysium_guard") == Some("1")
            && extra.option("auto") == Some("0")
            && extra.option("authfail") == Some("1")
            && extra.option("persist") == Some("0")
            && extra.option("maxfail") == Some("1")
            && extra.option("peerdns") == Some("0")
            && ["device", "username", "password"]
                .iter()
                .all(|k| main.option(k).is_some() && main.option(k) == extra.option(k))
    }

    pub fn bindings(&self, id: &str, kernel: &str) -> Result<Vec<Binding>, String> {
        let mut lines = Vec::new();
        for section in self
            .0
            .iter()
            .filter(|s| native_wan(s) && s.option("device") == Some(kernel))
        {
            let proto = section.option("proto").unwrap_or_default();
            let slot = section.option("elysium_session").unwrap_or("1");
            let key = if slot == "1" {
                id.to_owned()
            } else {
                let key = format!("{id}#{slot}");
                if !section.is_managed() || proto != "pppoe" || session_number(id, &key).is_none() {
                    return Err(INVALID.into());
                }
                key
            };
            lines.push(Binding {
                id: key,
                kernel: kernel.into(),
                interface: section.name.clone(),
                proto: proto.to_owned(),
            });
        }
        lines.sort_by(|a, b| a.id.cmp(&b.id));
        if lines.first().is_some_and(|line| line.id != id)
            || lines.windows(2).any(|pair| pair[0].id == pair[1].id)
            || (lines.len() > 1 && lines.iter().any(|line| line.proto != "pppoe"))
        {
            return Err(INVALID.into());
        }
        Ok(lines)
    }

    fn existing(&self, port: &PlannedPortRole, id: &str, name: &str) -> Result<Connection, String> {
        if !self
            .bindings(&port.stable_hardware_id, &port.kernel_name)?
            .iter()
            .any(|b| b.id == id && b.interface == name)
        {
            return Err(INVALID.into());
        }
        let mut matches = self
            .0
            .iter()
            .filter(|s| s.kind == "interface" && s.name == name);
        let section = matches.next().ok_or(INVALID)?;
        if matches.next().is_some() {
            return Err(INVALID.into());
        }
        let field = |key| section.option(key).ok_or(INVALID);
        let ip = |key| field(key)?.parse().map_err(|_| INVALID);
        match field("proto")? {
            "dhcp" => Ok(Connection::Dhcp),
            "pppoe" => Ok(Connection::Pppoe {
                username: field("username")?.to_owned(),
                password: field("password")?.to_owned(),
            }),
            "static" => Ok(Connection::StaticIpv4 {
                address: ip("ipaddr")?,
                netmask: ip("netmask")?,
                gateway: ip("gateway")?,
                dns_servers: section
                    .lists
                    .get("dns")
                    .into_iter()
                    .flatten()
                    .map(String::as_str)
                    .chain(
                        section
                            .option("dns")
                            .into_iter()
                            .flat_map(str::split_whitespace),
                    )
                    .map(|v| v.parse().map_err(|_| INVALID))
                    .collect::<Result<_, _>>()?,
            }),
            _ => Err(INVALID.into()),
        }
    }

    /// Resolve the physical profiles first so that an extra session can reuse
    /// even a newly entered credential, independently of JSON array order.
    pub fn resolve(
        &self,
        roles: &[PlannedPortRole],
        requests: &[RequestedUplinkConnectionProfile],
    ) -> Result<(Vec<Profile>, Vec<PlannedPortRole>), String> {
        let mut seen = HashSet::new();
        if requests.len() > crate::openwrt_multi_uplink_plan::MWAN3_ENGINE_MAX_UPLINKS
            || requests.iter().any(|p| !seen.insert(&p.stable_hardware_id))
        {
            return Err("invalid WAN session count or duplicate profile".into());
        }
        let mut profiles = Vec::new();
        let mut sessions = Vec::new();
        for port in roles.iter().filter(|p| p.role == PortRole::Wan) {
            let base = &port.stable_hardware_id;
            let primary = requests
                .iter()
                .find(|p| p.stable_hardware_id == *base)
                .ok_or("missing WAN profile")?;
            let main = self.connection(port, primary)?;
            for extra in requests
                .iter()
                .filter(|p| session_number(base, &p.stable_hardware_id).is_some())
            {
                let connection = match extra.connection {
                    Request::ReusePppoe => main.clone(),
                    _ => self.connection(port, extra)?,
                };
                if !matches!(main, Connection::Pppoe { .. })
                    || !matches!(connection, Connection::Pppoe { .. })
                {
                    return Err("only PPPoE supports additional sessions on the same port".into());
                }
                sessions.push(PlannedPortRole {
                    stable_hardware_id: extra.stable_hardware_id.clone(),
                    ..port.clone()
                });
                profiles.push(Profile {
                    stable_hardware_id: extra.stable_hardware_id.clone(),
                    connection,
                });
            }
            profiles.push(Profile {
                stable_hardware_id: base.clone(),
                connection: main,
            });
        }
        if requests.len() != profiles.len() {
            return Err("a WAN profile targets an unknown port or invalid session".into());
        }
        Ok((profiles, sessions))
    }

    fn connection(
        &self,
        port: &PlannedPortRole,
        profile: &RequestedUplinkConnectionProfile,
    ) -> Result<Connection, String> {
        Ok(match &profile.connection {
            Request::ExistingInterface { interface_name } => {
                return self.existing(port, &profile.stable_hardware_id, interface_name);
            }
            Request::ReusePppoe => return Err("the main WAN cannot reuse a secondary login".into()),
            Request::Dhcp => Connection::Dhcp,
            Request::Pppoe { username, password } => Connection::Pppoe {
                username: username.clone(),
                password: password.clone(),
            },
            Request::StaticIpv4 {
                address,
                netmask,
                gateway,
                dns_servers,
            } => Connection::StaticIpv4 {
                address: *address,
                netmask: *netmask,
                gateway: *gateway,
                dns_servers: dns_servers.clone(),
            },
        })
    }
}

pub(crate) fn read_policy(bindings: &[Binding]) -> Result<Option<Policy>, String> {
    if bindings.len() <= 1 {
        return Ok(None);
    }
    let sections = read_sections("/etc/config/mwan3")?;
    policy_from_config(&sections, bindings)
}

fn policy_from_config(
    sections: &[UciSection],
    bindings: &[Binding],
) -> Result<Option<Policy>, String> {
    let Some(rule) = sections
        .iter()
        .find(|s| s.kind == "rule" && s.name == "ely_default_v4" && s.is_managed())
    else {
        return Ok(None);
    };
    let name = rule.option("use_policy").ok_or(INVALID)?;
    let policy = sections
        .iter()
        .find(|s| s.kind == "policy" && s.name == name && s.is_managed())
        .ok_or(INVALID)?;
    let members = policy.lists.get("use_member").ok_or(INVALID)?;
    if members.len() != bindings.len() {
        return Err(INVALID.into());
    }
    let mut seen = HashSet::new();
    let mut lines = Vec::new();
    for id in members {
        let member = sections
            .iter()
            .find(|s| s.kind == "member" && s.name == *id && s.is_managed())
            .ok_or(INVALID)?;
        let line = bindings
            .iter()
            .find(|b| Some(b.interface.as_str()) == member.option("interface"))
            .ok_or(INVALID)?;
        let number = |field| {
            member
                .option(field)
                .and_then(|v| v.parse::<u16>().ok())
                .ok_or(INVALID)
        };
        let metric = number("metric")?;
        let weight = number("weight")?;
        if !seen.insert(&line.id)
            || !(1..=100).contains(&weight)
            || (name == "ely_balanced" && metric != 1)
        {
            return Err(INVALID.into());
        }
        lines.push((
            metric,
            RequestedWeightedUplink {
                stable_hardware_id: line.id.clone(),
                weight,
            },
        ));
    }
    match name {
        "ely_failover" => {
            lines.sort_by_key(|(metric, _)| *metric);
            if !lines
                .iter()
                .enumerate()
                .all(|(i, (rank, _))| *rank as usize == i + 1)
            {
                return Err(INVALID.into());
            }
            Ok(Some(Policy::Failover {
                ordered_stable_hardware_ids: lines
                    .into_iter()
                    .map(|(_, l)| l.stable_hardware_id)
                    .collect(),
            }))
        }
        "ely_balanced" => Ok(Some(Policy::LoadBalance {
            uplinks: lines.into_iter().map(|(_, l)| l).collect(),
        })),
        _ => Err(INVALID.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openwrt_multi_uplink_plan::{
        HealthCheckProfile, MultiUplinkPolicy, OpenWrtMultiUplinkPlan,
    };
    const NETWORK: &str = "
config interface 'wan'
 option device 'eth0'
 option proto 'pppoe'
 option username 'test-user'
 option password 'test-secret'
config interface 'ely_w002'
 option elysium_managed '1'
 option elysium_session '3'
 option device 'eth0'
 option proto 'pppoe'
 option username 'other-user'
 option password 'other-secret'
config interface 'ely_w003'
 option elysium_managed '1'
 option device 'eth1'
 option proto 'static'
 option ipaddr '192.0.2.6'
 option netmask '255.255.255.0'
 option gateway '192.0.2.1'
 list dns '192.0.2.1'
";
    fn roles() -> Vec<PlannedPortRole> {
        ["p0", "p1", "p2"]
            .iter()
            .enumerate()
            .map(|(i, &id)| PlannedPortRole {
                stable_hardware_id: id.into(),
                kernel_name: format!("eth{i}"),
                role: if i == 0 { PortRole::Wan } else { PortRole::Lan },
            })
            .collect()
    }
    fn request(id: &str, connection: Request) -> RequestedUplinkConnectionProfile {
        RequestedUplinkConnectionProfile {
            stable_hardware_id: id.into(),
            connection,
        }
    }
    fn keep(id: &str, name: &str) -> RequestedUplinkConnectionProfile {
        request(
            id,
            Request::ExistingInterface {
                interface_name: name.into(),
            },
        )
    }
    #[test]
    fn existing_profiles_are_bound_to_hardware_and_slot_and_never_logged() {
        let saved = SavedNetwork::fixture(NETWORK);
        let mut roles = roles();
        roles[1].role = PortRole::Wan;
        let (profiles, sessions) = saved
            .resolve(
                &roles,
                &[
                    keep("p1", "ely_w003"),
                    keep("p0#3", "ely_w002"),
                    keep("p0", "wan"),
                ],
            )
            .unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].kernel_name, "eth0");
        assert!(
            matches!(&profiles[0].connection,Connection::Pppoe{password,..} if password=="other-secret")
        );
        assert!(
            matches!(&profiles[1].connection,Connection::Pppoe{password,..} if password=="test-secret")
        );
        assert!(
            matches!(&profiles[2].connection,Connection::StaticIpv4{dns_servers,..} if dns_servers.len()==1)
        );
        assert!(!format!("{profiles:?}").contains("secret"));
        assert!(!format!("{profiles:?}").contains("test-user"));
        for bad in [
            keep("p0", "ely_w002"),
            keep("p0", "ely_w003"),
            keep("p0", "lan"),
        ] {
            assert!(
                saved
                    .resolve(&roles, &[bad, keep("p1", "ely_w003")])
                    .is_err()
            );
        }
    }

    #[test]
    fn same_port_reuse_resolves_the_new_primary_before_adding_independent_sessions() {
        let saved = SavedNetwork::fixture(NETWORK);
        let roles = roles();
        let (profiles, sessions) = saved
            .resolve(
                &roles,
                &[
                    request("p0#8", Request::ReusePppoe),
                    request(
                        "p0",
                        Request::Pppoe {
                            username: "new".into(),
                            password: "changed".into(),
                        },
                    ),
                ],
            )
            .unwrap();
        assert_eq!(profiles[0].connection, profiles[1].connection);
        assert!(
            matches!(&profiles[0].connection, Connection::Pppoe{username,..} if username=="new")
        );
        let policy = MultiUplinkPolicy::Failover {
            ordered_stable_hardware_ids: vec!["p0#8".into(), "p0".into()],
        };
        let plan = OpenWrtMultiUplinkPlan::for_sessions(
            &roles,
            &sessions,
            &policy,
            HealthCheckProfile {
                targets: vec!["1.1.1.1".parse().unwrap(), "8.8.8.8".parse().unwrap()],
                required_successes: 1,
            },
        )
        .unwrap();
        assert_eq!(plan.port_roles(), roles);
        assert_eq!(plan.lines.len(), 2);
        assert_eq!(plan.lines[1].member_metric, 1);
        assert!(
            plan.lines
                .iter()
                .all(|l| l.network_interface.len() + 6 <= 15)
        );
    }

    #[test]
    fn malformed_partial_or_non_pppoe_extra_profiles_are_rejected() {
        let saved = SavedNetwork::fixture(NETWORK);
        for id in ["p1#2", "p0#02", "p0#1", "p0#9", "p0#2#2", "p0", "p0#"] {
            assert!(
                saved
                    .resolve(
                        &roles(),
                        &[keep("p0", "wan"), request(id, Request::ReusePppoe)]
                    )
                    .is_err()
            );
        }
        assert!(
            saved
                .resolve(&roles(), &[request("p0", Request::ReusePppoe)])
                .is_err()
        );
        assert!(
            saved
                .resolve(
                    &roles(),
                    &[
                        request("p0", Request::Dhcp),
                        request("p0#2", Request::ReusePppoe)
                    ]
                )
                .is_err()
        );
        assert!(
            saved
                .resolve(
                    &roles(),
                    &[keep("p0", "wan"), request("p0#2", Request::Dhcp)]
                )
                .is_err()
        );
        assert!(
            saved
                .resolve(&roles(), &[keep("p0", "wan"), keep("p0#2", "ely_w002")])
                .is_err()
        );
    }

    #[test]
    fn readback_uses_member_metrics_and_weights_not_physical_order_or_factory_defaults() {
        let lines = SavedNetwork::fixture(NETWORK)
            .bindings("p0", "eth0")
            .unwrap();
        let config = "
config rule 'default_rule_v4'
 option use_policy 'balanced'
config rule 'ely_default_v4'
 option elysium_managed '1'
 option use_policy 'ely_failover'
config policy 'ely_failover'
 option elysium_managed '1'
 list use_member 'a'
 list use_member 'b'
config member 'a'
 option elysium_managed '1'
 option interface 'wan'
 option metric '2'
 option weight '1'
config member 'b'
 option elysium_managed '1'
 option interface 'ely_w002'
 option metric '1'
 option weight '1'
";
        let policy = |text: &str| policy_from_config(&parse_uci_sections(text), &lines);
        assert_eq!(
            policy(config).unwrap(),
            Some(Policy::Failover {
                ordered_stable_hardware_ids: vec!["p0#3".into(), "p0".into()]
            })
        );
        let balanced = config
            .replace("ely_failover", "ely_balanced")
            .replace("metric '2'", "metric '1'")
            .replacen("weight '1'", "weight '3'", 1);
        let Some(Policy::LoadBalance { uplinks }) = policy(&balanced).unwrap() else {
            panic!()
        };
        assert_eq!((uplinks[0].weight, uplinks[1].weight), (3, 1));
        assert!(policy(&balanced.replace("weight '3'", "weight '0'")).is_err());
        assert!(policy(&config.replace("ely_w002", "wan")).is_err());
        assert!(policy(&config.replace("metric '2'", "metric '1'")).is_err());
    }
}
