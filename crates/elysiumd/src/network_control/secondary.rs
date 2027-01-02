//! A second login is never an ordinary WAN reconnect candidate. One successful
//! trial authorizes one attempt on the same unchanged primary. Only the sibling
//! may be stopped by this module.
use super::{
    PortRole, RequestedUplinkConnection as Login, RequestedUplinkConnectionProfile as Request,
};
use crate::network_ports::PlannedPortRole as Port;

pub(super) fn validate_request<'a>(
    current: &[Port],
    planned: &'a [Port],
    requests: &[Request],
) -> Result<&'a Port, String> {
    const ERROR: &str = "remove additional PPPoE sessions before changing the primary connection";
    let mut uplinks = planned.iter().filter(|p| p.role == PortRole::Wan);
    let port = uplinks.next().ok_or(ERROR)?;
    if uplinks.next().is_some() || planned.len()!=current.len()
        || !planned.iter().all(|p| current.contains(p)) || requests.len()!=2
        || !requests.iter().any(|r| r.stable_hardware_id==port.stable_hardware_id
            && matches!(&r.connection, Login::ExistingInterface{interface_name} if interface_name=="wan"))
        || !requests.iter().any(|r| crate::uplink_settings::session_number(&port.stable_hardware_id,&r.stable_hardware_id)==Some(2)
            && matches!(r.connection,Login::ReusePppoe))
    {return Err(ERROR.into());}
    Ok(port)
}

#[cfg(target_os = "linux")]
pub(super) use linux::*;

// The default mwan3 configuration has reserved slots. Find the second
// interface's active table rather than assuming it will be table 2.
#[cfg(any(target_os = "linux", test))]
fn routes_ready(routes: &str) -> bool {
    ["pppoe-wan", "pppoe-ely_w002"].iter().all(|device| {
        routes
            .lines()
            .filter(|line| line.starts_with("default "))
            .any(|line| {
                let mut fields = line.split_whitespace();
                if fields.find(|&s| s == "dev").is_none()
                    || fields.next() != Some(*device)
                    || fields.find(|&s| s == "table").is_none()
                {
                    return false;
                }
                let Some(table) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
                    return false;
                };
                (1..=60).contains(&table)
                    && (table == 1) == (*device == "pppoe-wan")
                    && routes
                        .lines()
                        .any(|s| s.contains(&format!(" dev br-lan table {table} ")))
            })
    })
}

#[cfg(target_os = "linux")]
mod linux {
    use super::super::ProductionNetworkControlBackend;
    use crate::dial_probe::{reachable, session_identity};
    use crate::uplink_settings::SavedNetwork;
    use std::net::Ipv4Addr;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    use std::{fs, thread};

    const MAIN: &str = "pppoe-wan";
    const EXTRA: &str = "pppoe-ely_w002";
    const SERVICE: &str = "network.interface.ely_w002";
    // Cleared by boot, retained across networkd restarts.
    const ATTEMPT: &str = "/var/run/elysium/secondary-started";

    fn index(dev: &str) -> Option<u32> {
        fs::read_to_string(format!("/sys/class/net/{dev}/ifindex"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }
    pub(crate) fn primary_index() -> Option<u32> {
        index(MAIN)
    }

    fn ubus(service: &str, action: &str) -> bool {
        Command::new("/bin/ubus")
            .args(["-t", "2", "call", service, action])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    pub(crate) fn stop() {
        ubus(SERVICE, "down");
    }

    // While mwan3 builds the per-WAN tables its unreachable rule can briefly
    // precede both the LAN and default routes. Keep primary-marked traffic
    // on the original route and protect replies to connected networks.
    // Both rules are below the existing Elysium World application policy.
    const RETURN_MARKER: &str = "/var/run/elysium/secondary-return";
    // Install atomically before mwan3's mangle hook. Otherwise it can select
    // the second line even before that line has a usable routing table.
    // Keep unrelated bits (including World) and let mwan3 save the primary
    // selection to conntrack for flows that start during this interval.
    const HOLD: &str = r#"create table ip elysium_secondary_hold
        add chain ip elysium_secondary_hold pre { type filter hook prerouting priority -151; policy accept; }
        add rule ip elysium_secondary_hold pre iifname "br-lan" meta mark & 0x00003f00 == 0 meta mark set meta mark | 0x00000100
        add chain ip elysium_secondary_hold out { type route hook output priority -151; policy accept; }
        add rule ip elysium_secondary_hold out oifname "pppoe-wan" meta mark & 0x00003f00 == 0 meta mark set meta mark | 0x00000100"#;

    fn nft(script: &str) -> Option<String> {
        let out = Command::new("nft")
            .env_clear()
            .env("PATH", "/usr/sbin:/sbin:/usr/bin:/bin")
            .arg(script)
            .stdin(Stdio::null())
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }
    fn hold_absent() -> bool {
        nft("list tables").is_some_and(|out| {
            !out.lines()
                .any(|s| s.trim() == "table ip elysium_secondary_hold")
        })
    }
    const RULES: [(&str, &[&str]); 2] = [
        (
            "995",
            &["iif", MAIN, "lookup", "main", "suppress_prefixlength", "0"],
        ),
        ("996", &["fwmark", "0x100/0x3f00", "lookup", "main"]),
    ];
    fn policy_rule(op: &str, (priority, selector): (&str, &[&str])) -> bool {
        Command::new("/sbin/ip")
            .args(["-4", "rule", op, "pref", priority])
            .args(selector)
            .status()
            .is_ok_and(|s| s.success())
    }
    fn free_priority(priority: &str) -> bool {
        Command::new("/sbin/ip")
            .args(["-4", "rule", "show", "pref", priority])
            .output()
            .is_ok_and(|o| o.status.success() && o.stdout.is_empty())
    }
    pub(crate) fn recover_return_rule() {
        if !fs::symlink_metadata(RETURN_MARKER).is_ok_and(|m| m.is_file() && m.len() == 0) {
            return;
        }
        let mut cleared = hold_absent() || nft("delete table ip elysium_secondary_hold").is_some();
        for rule in RULES {
            cleared &= free_priority(rule.0) || policy_rule("del", rule);
        }
        if cleared {
            let _ = fs::remove_file(RETURN_MARKER);
        }
    }
    // The init script returns before the kernel has both routes. The managed
    // profile puts wan first (table 1). Require a stable path in each direction.
    fn wait_for_routes(primary: (u32, Ipv4Addr)) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut ready = None;
        while Instant::now() < deadline {
            if primary_index() != Some(primary.0) {
                return false;
            }
            let Ok(out) = Command::new("/sbin/ip")
                .args(["-4", "route", "show", "table", "all"])
                .output()
            else {
                return false;
            };
            let routes = String::from_utf8_lossy(&out.stdout);
            if out.status.success() && super::routes_ready(&routes) {
                if ready.get_or_insert_with(Instant::now).elapsed() >= Duration::from_millis(400) {
                    return session_identity(MAIN) == Some(primary);
                }
            } else {
                ready = None;
            }
            thread::sleep(Duration::from_millis(100));
        }
        false
    }
    pub(crate) fn activate_policy(primary: (u32, Ipv4Addr)) -> bool {
        let Some(extra) = session_identity(EXTRA) else {
            return false;
        };
        if session_identity(MAIN) != Some(primary)
            || !RULES.iter().all(|r| free_priority(r.0))
            || !hold_absent()
            || fs::File::create_new(RETURN_MARKER).is_err()
        {
            return false;
        }
        let started = RULES.into_iter().all(|r| policy_rule("add", r))
            && nft(HOLD).is_some()
            && Command::new("/etc/init.d/mwan3")
                .arg("start")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
            && wait_for_routes(primary);
        recover_return_rule();
        started
            && hold_absent()
            && RULES.iter().all(|r| free_priority(r.0))
            && reachable(MAIN)
            && reachable(EXTRA)
            && session_identity(MAIN) == Some(primary)
            && session_identity(EXTRA) == Some(extra)
    }

    pub(crate) fn recovery_message() -> &'static str {
        if primary_index().is_none() {
            ubus("network.interface.wan", "up");
        }
        if reachable(MAIN) {
            "secondary PPPoE failed; restored primary configuration"
        } else {
            "secondary PPPoE failed; waiting for primary internet"
        }
    }
    fn refused() -> bool {
        let Ok(out) = Command::new("/bin/ubus")
            .args(["-t", "1", "call", SERVICE, "status"])
            .output()
        else {
            return true;
        };
        let Ok(s) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
            return true;
        };
        !out.status.success() || s["errors"].as_array().is_some_and(|v| !v.is_empty())
    }

    fn block_retry() -> bool {
        // Same notification as netifd's proto_block_restart. maxfail limits
        // pppd, but does not itself stop netifd launching a fresh process.
        Command::new("/bin/ubus")
            .args([
                "-t",
                "2",
                "call",
                "network.interface",
                "notify_proto",
                r#"{"interface":"ely_w002","action":4}"#,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    fn start_sibling(manual: bool) -> bool {
        if !manual {
            return ubus(SERVICE, "up");
        }
        // Read the committed, validated profile inside the child. No credential
        // is interpolated into the script, argv, logs or a temporary file.
        const ADD: &str = r#"
            let c=require("uci").cursor().get_all("network","ely_w002");
            let rpc=require("ubus");
            let b=rpc.connect();
            if (!c || !b || c.proto!="pppoe" || c.elysium_guard!="1" || c.auto!="0") exit(1);
            let opts={name:"ely_w002",device:c.device,proto:"pppoe",
                username:c.username,password:c.password,ipv6:"0",metric:int(c.metric),
                peerdns:false,maxfail:"1",persist:"0",authfail:"1",
                pppd_options:"lcp-restart 1 lcp-max-configure 30 lcp-max-terminate 6"};
            b.call("network","add_dynamic",opts);
            if (rpc.error()) exit(2);
        "#;
        Command::new("/usr/bin/ucode")
            .args(["-e", ADD])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    pub(crate) fn enable(primary: (u32, Ipv4Addr), manual: bool) -> bool {
        if !SavedNetwork::read().is_ok_and(|s| s.guarded_sibling())
            || session_identity(MAIN) != Some(primary)
            || !reachable(MAIN)
            || index(EXTRA).is_some()
        {
            return false;
        }
        let marked = match fs::File::create_new(ATTEMPT) {
            Ok(_) => true,
            Err(e) => manual && e.kind() == std::io::ErrorKind::AlreadyExists,
        };
        if !marked
            || session_identity(MAIN) != Some(primary)
            || !start_sibling(manual)
            || !block_retry()
        {
            return false;
        }
        let deadline = Instant::now() + Duration::from_secs(9);
        let mut checked = None;
        while Instant::now() < deadline {
            thread::sleep(Duration::from_millis(250));
            if primary_index() != Some(primary.0) || refused() || !reachable(MAIN) {
                return false;
            }
            if let Some(second) = session_identity(EXTRA) {
                if second.1 == primary.1 {
                    return false;
                }
                // netifd may create the PPP device before IPCP finishes.
                if let Some(previous) = checked {
                    return previous == second
                        && reachable(EXTRA)
                        && reachable(MAIN)
                        && session_identity(MAIN) == Some(primary)
                        && session_identity(EXTRA) == Some(second)
                        && fs::write(ATTEMPT, format!("{} {}", primary.0, second.0)).is_ok();
                }
                if reachable(EXTRA) {
                    checked = Some(second);
                    thread::sleep(Duration::from_millis(750));
                }
            } else if checked.is_some() {
                return false;
            }
        }
        false
    }

    pub(crate) fn supervise(backend: ProductionNetworkControlBackend) {
        // Do not generate probes or touch the network on a normal single WAN.
        thread::spawn(move || {
            let mut previous = None;
            let mut guarded = false;
            let mut lost = 0;
            loop {
                thread::sleep(Duration::from_secs(2));
                let Ok(_lock) = backend.operation_lock.try_lock() else {
                    continue;
                };
                let Ok(stamp) = fs::metadata("/etc/config/network").and_then(|m| m.modified())
                else {
                    continue;
                };
                if previous != Some(stamp) {
                    let Ok(saved) = SavedNetwork::read() else {
                        continue;
                    };
                    guarded = saved.guarded_sibling();
                    previous = Some(stamp);
                    if !guarded {
                        lost = 0;
                    }
                }
                if !guarded || backend.network_change_is_active().unwrap_or(true) {
                    continue;
                }
                let Ok(_mutation) = backend.mutation_guard() else {
                    continue;
                };
                let main = primary_index();
                let sibling = index(EXTRA);
                if !fs::exists(ATTEMPT).unwrap_or(true) {
                    if let Some(i) = session_identity(MAIN)
                        && reachable(MAIN)
                    {
                        if !enable(i, false) {
                            stop();
                        }
                    }
                    continue;
                }
                if let (Some(m), Some(s)) = (main, sibling) {
                    if fs::read_to_string(ATTEMPT).is_ok_and(|v| v == format!("{m} {s}")) {
                        if reachable(MAIN) && reachable(EXTRA) {
                            lost = 0;
                            continue;
                        }
                        lost += 1;
                        if lost < 2 {
                            continue;
                        }
                    }
                } else if sibling.is_none() && fs::metadata(ATTEMPT).is_ok_and(|m| m.len() == 0) {
                    continue;
                }
                stop();
                let _ = fs::write(ATTEMPT, b"");
                lost = 0;
                if main.is_none() {
                    ubus("network.interface.wan", "up");
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn both_tables_must_have_their_own_default_and_lan_route() {
        let routes = "default dev pppoe-wan table 1 proto static\n\
            default via 192.0.2.1 dev pppoe-ely_w002 table 5 proto static\n\
            192.168.1.0/24 dev br-lan table 1 proto kernel\n\
            192.168.1.0/24 dev br-lan table 5 proto kernel\n";
        assert!(super::routes_ready(routes));
        for missing in routes.lines() {
            assert!(!super::routes_ready(&routes.replace(missing, "")));
        }
        assert!(!super::routes_ready(&routes.replace("table 5", "table 1")));
        assert!(!super::routes_ready(
            &routes.replace("table 5", "table 254")
        ));
    }

    use super::*;
    #[test]
    fn only_one_reused_sibling_on_unchanged_ports_is_eligible() {
        let mut ports = [
            Port {
                kernel_name: "eth0".into(),
                stable_hardware_id: "p".into(),
                role: PortRole::Wan,
            },
            Port {
                kernel_name: "eth1".into(),
                stable_hardware_id: "q".into(),
                role: PortRole::Lan,
            },
        ];
        let original = ports.clone();
        let mut req = [
            Request {
                stable_hardware_id: "p#2".into(),
                connection: Login::ReusePppoe,
            },
            Request {
                stable_hardware_id: "p".into(),
                connection: Login::ExistingInterface {
                    interface_name: "wan".into(),
                },
            },
        ];
        assert!(validate_request(&original, &ports, &req).is_ok());
        ports[1].role = PortRole::Wan;
        assert!(validate_request(&original, &ports, &req).is_err());
        ports[1].role = PortRole::Lan;
        req[0].stable_hardware_id = "p#3".into();
        assert!(validate_request(&original, &ports, &req).is_err());
        req[0].stable_hardware_id = "p#2".into();
        req[0].connection = Login::Pppoe {
            username: "x".into(),
            password: "y".into(),
        };
        assert!(validate_request(&original, &ports, &req).is_err());
    }
}
