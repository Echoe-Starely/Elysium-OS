//! OpenWrt logread, newest first. Only fixed labels and validated UTC times leave this module.
use super::{
    AlertSeverity, EventCoverage, MAX_NORMALIZED_EVENTS, NormalizedSystemEvent,
    SystemStatusSnapshot, activity,
};
use std::collections::HashMap;

// A burst of World traffic can fill the display in seconds. Look farther back
// within logd's existing in-memory ring, without persisting logs or following it.
const MAX_LOG_LINES: usize = 2_000;

#[cfg(target_os = "linux")]
fn recent_log() -> Option<Vec<u8>> {
    use std::{process::Command, time::Duration};

    // Ask only this child for UTC. The UI applies the configured time zone once.
    let mut command = Command::new("logread");
    command
        .args(["-l", &MAX_LOG_LINES.to_string()])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("TZ", "UTC0")
        .env("LC_ALL", "C");
    let output = crate::package_command::capture(
        &mut command,
        4 * 1024 * 1024,
        Duration::from_secs(1),
        false,
    )
    .ok()?;
    output.status.success().then_some(output.stdout)
}

#[cfg(not(target_os = "linux"))]
fn recent_log() -> Option<Vec<u8>> {
    None
}

impl SystemStatusSnapshot {
    pub(crate) fn read_live_events(&mut self) {
        let bytes = recent_log();
        let log = bytes.as_deref().map(String::from_utf8_lossy);
        let (events, coverage) = collect(log.as_deref().unwrap_or_default(), activity::snapshot());
        self.events_available = log.is_some();
        self.events = events;
        self.event_coverage = Some(coverage);
    }
}

type Labels = (&'static str, &'static str);

fn timestamp(header: &[&str]) -> Option<String> {
    let [weekday, month, day, clock, year] = header else {
        return None;
    };
    if !matches!(
        *weekday,
        "Mon" | "Tue" | "Wed" | "Thu" | "Fri" | "Sat" | "Sun"
    ) || year.len() != 4
        || day.len() > 2
        || clock.len() != 8
    {
        return None;
    }
    let year: u16 = year.parse().ok()?;
    let day: u8 = day.parse().ok()?;
    let month = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| m == month)?
        + 1;
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let limit = [
        31,
        28 + u8::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ][month - 1];
    let mut time = clock.split(':');
    let h: u8 = time.next()?.parse().ok()?;
    let m: u8 = time.next()?.parse().ok()?;
    let s: u8 = time.next()?.parse().ok()?;
    if year < 1970
        || !(1..=limit).contains(&day)
        || h > 23
        || m > 59
        || s > 59
        || time.next().is_some()
    {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z"
    ))
}

fn source(tag: &str) -> Labels {
    match tag {
        "netifd" => ("network", "netifd"),
        "udhcpc" | "odhcp6c" => ("network", "DHCP client"),
        "dnsmasq-dhcp" | "odhcpd" => ("network", "DHCP"),
        "dnsmasq" => ("network", "dnsmasq"),
        "hostapd" | "wpa_supplicant" => ("network", "Wi-Fi"),
        "pppd" => ("network", "PPP"),
        "firewall" | "fw4" => ("security", "fw4"),
        "dropbear" | "sshd" => ("security", "SSH"),
        "uhttpd" => ("services", "uHTTPd"),
        "procd" => ("services", "procd"),
        "kernel" => ("system", "Kernel"),
        "cron" | "crond" => ("services", "cron"),
        "elysiumd" => ("services", "elysiumd"),
        "elysium-networkd" => ("network", "elysium-networkd"),
        "elysium-world" | "elysium-world-runner" | "world-core" => ("world", "World"),
        "elysium-chat" | "elysium-qq-service" => ("chat", "Chat"),
        "elysium-bili-service" => ("chat", "Bilibili"),
        "ntpd" | "sysntpd" => ("system", "NTP"),
        _ => ("system", "OpenWrt"),
    }
}

// procd forwards the core's stderr to daemon.err, even for successful
// fallback attempts. Interpret the result enum, never the raw target or error.
fn direct_event(msg: &str) -> Option<(AlertSeverity, Labels)> {
    let (record, fields) = msg.split_once(' ')?;
    if !matches!(record, "world-direct-target" | "world-direct-dial") || fields.len() > 1024 {
        return None;
    }
    let payload: serde_json::Value = serde_json::from_str(fields).ok()?;
    let field = if record == "world-direct-target" {
        "result"
    } else {
        "attemptResult"
    };
    Some(match payload[field].as_str()? {
        "primary" if field == "result" => (
            AlertSeverity::Info,
            ("直连采用首选地址", "Direct route used the primary address"),
        ),
        "backup" if field == "result" => (
            AlertSeverity::Info,
            ("直连采用备用地址", "Direct route used a fallback address"),
        ),
        "connected" if field == "attemptResult" => (
            AlertSeverity::Info,
            ("直连候选已接通", "Direct route candidate connected"),
        ),
        "cancelled" if field == "attemptResult" => (
            AlertSeverity::Info,
            ("直连候选已取消", "Direct route candidate cancelled"),
        ),
        "failed" if field == "attemptResult" => (
            AlertSeverity::Warning,
            ("直连候选连接失败", "Direct route candidate failed"),
        ),
        "timeout" if field == "attemptResult" => (
            AlertSeverity::Warning,
            ("直连候选超时", "Direct route candidate timed out"),
        ),
        "failed" if payload["lastStage"] == "direct-dns" => (
            AlertSeverity::Danger,
            ("直连域名解析失败", "Direct DNS lookup failed"),
        ),
        "timeout" if payload["lastStage"] == "direct-dns" => (
            AlertSeverity::Danger,
            ("直连域名解析超时", "Direct DNS lookup timed out"),
        ),
        "failed" => (
            AlertSeverity::Danger,
            ("直连出站失败", "Direct connection failed"),
        ),
        "timeout" => (
            AlertSeverity::Danger,
            ("直连出站超时", "Direct connection timed out"),
        ),
        _ => return None,
    })
}

fn action(tag: &str, msg: &str, level: &mut AlertSeverity) -> Labels {
    let lower = msg.to_ascii_lowercase();
    let has = |needle| lower.contains(needle);
    let failed = has("failed") || has("failure") || has("error") || has("denied");
    let timed_out = has("timeout") || has("timed out");
    if failed {
        *level = AlertSeverity::Danger;
    }
    if timed_out && matches!(level, AlertSeverity::Info) {
        *level = AlertSeverity::Warning;
    }
    if tag == "World" {
        if let Some((severity, labels)) = direct_event(msg) {
            *level = severity;
            return labels;
        }
        match msg {
            "standby-ready" => {
                *level = AlertSeverity::Info;
                return ("备用连接已就绪", "Standby connection ready");
            }
            "runtime starting" => return ("正在启动网络接管", "Starting network routing"),
            "runtime stopped" => return ("网络接管已停止", "Network routing stopped"),
            "runtime ready" => return ("网络接管已就绪", "Network routing ready"),
            "runtime networkPolicyFailed" => {
                return ("网络接管规则安装失败", "Failed to install routing policy");
            }
            "runtime readinessTimedOut" => {
                *level = AlertSeverity::Danger;
                return ("等待内核启动超时", "Core startup timed out");
            }
            _ => {}
        }
        if msg.starts_with("client stream ended: ") {
            return ("客户端连接已结束", "Client stream ended");
        }
        if msg.starts_with("dial-timing ") && msg.split_whitespace().any(|f| f == "result=ok") {
            *level = AlertSeverity::Info;
            return ("连接已建立", "Connection established");
        }
        if msg.starts_with("world-policy-reject ") {
            *level = AlertSeverity::Warning;
            return ("策略拒绝了连接", "Connection rejected by policy");
        }
        if msg.starts_with("world-timeout ") {
            return ("出站连接超时", "Outbound connection timed out");
        }
        if msg.starts_with("route failed: policy-dns ") {
            return ("分流地址解析失败", "Failed to resolve routing destination");
        }
        if msg.starts_with("route failed: direct") {
            return ("直连出站失败", "Direct connection failed");
        }
        if msg.starts_with("route failed: ") {
            return ("分流连接失败", "Routed connection failed");
        }
        if msg.starts_with("listener accept failed: ") {
            return ("入站连接失败", "Inbound connection failed");
        }
    }
    if tag == "Chat" {
        if msg.starts_with("dataUnavailable ") {
            *level = AlertSeverity::Danger;
            return ("无法访问应用数据", "App data unavailable");
        }
        if msg.starts_with("Restarting QQ after") {
            return (
                "二维码请求未响应，正在重启 QQ",
                "Restarting QQ after unanswered QR requests",
            );
        }
    }
    if has("out of memory") || has("oom-kill") {
        return ("系统内存不足", "Out of memory");
    }
    if has("i/o error") {
        return ("磁盘读写失败", "Disk I/O error");
    }
    if has("ext4-fs error") || has("btrfs error") {
        return ("文件系统出错", "File system error");
    }
    if has("no space left") {
        return ("可用空间不足", "Out of storage space");
    }
    if has("auth fail")
        || has("bad password")
        || (failed && (has("login") || has("password") || has("authentication")))
    {
        return ("身份验证失败", "Authentication failed");
    }
    if has("auth succeeded") || has("accepted publickey") || has("accepted password") {
        return ("身份验证通过", "Authentication succeeded");
    }
    if has("link is down") || has("link down") {
        return ("端口链路断开", "Port link down");
    }
    if has("link is up") || has("link up") {
        return ("端口链路接通", "Port link up");
    }
    if has("link connectivity loss") {
        return ("接口失去连接", "Interface lost connectivity");
    }
    if has("link connectivity") {
        return ("接口已连接", "Interface connected");
    }
    if has("interface ") {
        if has("is setting up") {
            return ("正在配置网络接口", "Configuring network interface");
        }
        if has("is now up") {
            return ("网络接口已启用", "Network interface up");
        }
        if has("is now down") {
            return ("网络接口已停用", "Network interface down");
        }
    }
    if has("dhcpdiscover") {
        return ("收到地址发现请求", "DHCP discovery received");
    }
    if has("dhcpoffer") {
        return ("提供可用地址", "DHCP address offered");
    }
    if has("dhcprequest") {
        return ("收到地址申请", "DHCP request received");
    }
    if has("dhcpack") {
        return ("已确认地址租约", "DHCP lease acknowledged");
    }
    if has("dhcpnak") {
        return ("已拒绝地址申请", "DHCP request rejected");
    }
    if has("dhcprelease") {
        return ("已释放地址租约", "DHCP lease released");
    }
    if has("lease of ") && has("obtained") {
        return ("已获取地址租约", "DHCP lease acquired");
    }
    if has("no lease") {
        return ("未获取地址租约", "No DHCP lease obtained");
    }
    if has("broadcasting discover") {
        return ("正在搜索 DHCP 服务", "Discovering DHCP server");
    }
    if has("using nameserver") {
        return ("已选用 DNS 服务器", "DNS server selected");
    }
    if has("reloading firewall") {
        return ("正在重载防火墙", "Reloading firewall");
    }
    if has("crash loop") {
        *level = AlertSeverity::Danger;
        return ("服务反复异常退出", "Service in a crash loop");
    }
    if timed_out {
        return ("操作超时", "Operation timed out");
    }
    if failed {
        return (
            "操作失败，原因未细分",
            "Operation failed, cause unspecified",
        );
    }
    if has("restarting") || has("respawning") {
        return ("正在重新启动服务", "Restarting service");
    }
    if has("terminated") || has("exiting") {
        return ("进程退出", "Process exited");
    }
    if lower.starts_with("started") || lower.starts_with("normal startup") {
        return ("服务已启动", "Service started");
    }
    if has("starting ") {
        return ("正在启动服务", "Starting service");
    }
    if has("reloading ") {
        return ("正在重载配置", "Reloading configuration");
    }
    match level {
        AlertSeverity::Danger => ("错误类型未识别", "Unrecognized error"),
        AlertSeverity::Warning => ("警告类型未识别", "Unrecognized warning"),
        AlertSeverity::Info => ("未分类的系统记录", "Unclassified log entry"),
    }
}

fn parse_log_entry(index: usize, line: &str) -> Option<NormalizedSystemEvent> {
    let (head, msg) = line.split_once(": ")?;
    let (prefix, tag) = head.rsplit_once(' ')?;
    let (stamp, facility) = prefix.rsplit_once(' ').unwrap_or(("", prefix));
    let (_, priority) = facility.rsplit_once('.')?;
    let mut severity = match priority {
        "emerg" | "alert" | "crit" | "err" => AlertSeverity::Danger,
        "warn" | "warning" => AlertSeverity::Warning,
        "notice" | "info" | "debug" => AlertSeverity::Info,
        _ => return None,
    };
    let (category, origin) = source(tag.split('[').next()?);
    let (zh, en) = action(origin, msg, &mut severity);
    let category = match en {
        "Out of memory" => "resources",
        "Disk I/O error" | "File system error" | "Out of storage space" => "storage",
        "Authentication failed" | "Authentication succeeded" => "security",
        _ => category,
    };
    Some(NormalizedSystemEvent {
        id: format!("event-{index}-{category}"),
        severity,
        category: category.into(),
        title: zh.into(),
        title_en: en.into(),
        detail: origin.into(),
        recorded_at: timestamp(&stamp.split_whitespace().collect::<Vec<_>>()),
        occurrences: 1,
    })
}

pub fn normalize_log_events(input: &str) -> Vec<NormalizedSystemEvent> {
    collect(input, None).0
}

fn collect(
    input: &str,
    management: Option<(Vec<NormalizedSystemEvent>, bool)>,
) -> (Vec<NormalizedSystemEvent>, EventCoverage) {
    let mut coverage = EventCoverage {
        log_lines: 0,
        parsed_lines: 0,
        log_window_full: false,
        management_available: management.is_some(),
        management_truncated: false,
        display_truncated: false,
    };
    let mut events: Vec<NormalizedSystemEvent> = Vec::new();
    let mut groups = HashMap::new();
    for (index, line) in input.lines().rev().take(MAX_LOG_LINES).enumerate() {
        coverage.log_lines += 1;
        let Some(event) = parse_log_entry(index, line) else {
            continue;
        };
        coverage.parsed_lines += 1;
        // Count matching redacted log lines, not unique failed connections.
        // Never collapse unknown timestamps or distinct management requests.
        if let Some(at) = &event.recorded_at {
            let key = (
                at.clone(),
                event.category.clone(),
                event.detail.clone(),
                event.title.clone(),
                std::mem::discriminant(&event.severity),
            );
            let slot = *groups.entry(key).or_insert(events.len());
            if slot < events.len() {
                events[slot].occurrences += 1;
                continue;
            }
        }
        events.push(event);
    }
    coverage.log_window_full = coverage.log_lines == MAX_LOG_LINES;
    if let Some((replies, truncated)) = management {
        coverage.management_truncated = truncated;
        events.extend(replies);
    }
    events.sort_by(|a, b| b.recorded_at.cmp(&a.recorded_at));
    if events.len() > MAX_NORMALIZED_EVENTS {
        coverage.display_truncated = true;
        events = select_recent(events);
    }
    (events, coverage)
}

// Keep all 48 or fewer management replies. Give each observed system source
// its newest group, then its second newest, etc. Resolve ties by recency and
// return those selected rows in the original descending timestamp order.
fn select_recent(events: Vec<NormalizedSystemEvent>) -> Vec<NormalizedSystemEvent> {
    let mut counts = HashMap::new();
    let mut order = Vec::with_capacity(events.len());
    for (index, event) in events.iter().enumerate() {
        let rank = if event.category == "management" {
            0
        } else {
            let count = counts.entry((&event.category, &event.detail)).or_insert(0);
            *count += 1;
            *count
        };
        order.push((rank, index));
    }
    order.sort_unstable();
    let mut selected = vec![false; events.len()];
    for (_, index) in order.into_iter().take(MAX_NORMALIZED_EVENTS) {
        selected[index] = true;
    }
    events
        .into_iter()
        .zip(selected)
        .filter_map(|(event, keep)| keep.then_some(event))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stderr_transport_does_not_make_successful_fallbacks_errors() {
        let events = normalize_log_events(
            r#"daemon.err world-core[7]: world-direct-dial {"attemptResult":"failed","error":"secret"}
daemon.err world-core[7]: world-direct-dial {"attemptResult":"connected","error":null}
daemon.err world-core[7]: world-direct-target {"result":"backup","target":"private.example"}"#,
        );
        assert_eq!(events.len(), 3);
        assert!(matches!(events[0].severity, AlertSeverity::Info));
        assert!(matches!(events[1].severity, AlertSeverity::Info));
        assert!(matches!(events[2].severity, AlertSeverity::Warning));
        let text = serde_json::to_string(&events).unwrap();
        assert!(!text.contains("secret") && !text.contains("private.example"));
    }

    #[test]
    fn utc_order_and_redaction_preserve_each_action() {
        let records = normalize_log_events(
            "Mon Dec 21 23:59:57 2026 daemon.info dnsmasq-dhcp[13]: DHCPDISCOVER(private) 10.0.0.1\n\
             Mon Dec 21 23:59:58 2026 daemon.info dnsmasq-dhcp[13]: DHCPACK(private) 10.0.0.1\n\
             Mon Dec 21 23:59:59 2026 user.notice elysium-world: runtime ready\n\
             Tue Dec 22 00:00:00 2026 daemon.err world-core[82]: world-timeout secret\n\
             Tue Dec 22 00:00:01 2026 user.notice elysium-chat: dataUnavailable stage=private\n\
             Tue Dec 22 00:00:02 2026 daemon.warn private[13]: my secret",
        );
        assert_eq!(records.len(), 6);
        assert_eq!(
            records[0].recorded_at.as_deref(),
            Some("2026-12-22T00:00:02Z")
        );
        assert_eq!(records[0].detail, "OpenWrt");
        assert_eq!(records[1].category, "chat");
        assert!(matches!(records[1].severity, AlertSeverity::Danger));
        assert_eq!(records[2].title_en, "Outbound connection timed out");
        assert_eq!(records[3].title_en, "Network routing ready");
        assert_eq!(records[4].title_en, "DHCP lease acknowledged");
        assert_eq!(records[5].title_en, "DHCP discovery received");
        let text = serde_json::to_string(&records).unwrap();
        for private in ["private", "secret", "10.0.0.1", "[82]"] {
            assert!(!text.contains(private));
        }
    }

    #[test]
    fn counts_same_second_redacted_repeats_without_combining_sources_levels_or_times() {
        let (events, sample) = collect(
            "Tue Dec 22 00:00:01 2026 daemon.err world-core[18]: world-timeout private.example\n\
             Tue Dec 22 00:00:01 2026 daemon.err dnsmasq: timeout\n\
             Tue Dec 22 00:00:01 2026 daemon.err netifd: timeout\n\
             Tue Dec 22 00:00:01 2026 daemon.err world-core[18]: world-timeout 192.168.1.1\n\
             Tue Dec 22 00:00:01 2026 daemon.warn world-core[18]: world-timeout secret\n\
             Tue Dec 22 00:00:02 2026 daemon.err world-core[18]: world-timeout secret\n\
             unexpected line containing private.example",
            Some((vec![], false)),
        );
        assert_eq!(sample.log_lines, 7);
        assert_eq!(sample.parsed_lines, 6);
        assert!(sample.management_available);
        assert!(
            !sample.management_truncated && !sample.log_window_full && !sample.display_truncated
        );
        assert_eq!(events.len(), 5);
        assert_eq!(
            events[0].recorded_at.as_deref(),
            Some("2026-12-22T00:00:02Z")
        );
        assert_eq!(events[0].occurrences, 1);
        assert_eq!(events[1].occurrences, 1);
        assert!(matches!(events[1].severity, AlertSeverity::Warning));
        assert_eq!(events[2].occurrences, 2);
        assert_eq!(events[3].detail, "netifd");
        assert_eq!(events[4].detail, "dnsmasq");
        let json = serde_json::to_string(&(events, sample)).unwrap();
        for secret in ["private.example", "192.168.1.1", "secret", "[18]"] {
            assert!(!json.contains(secret));
        }
    }

    #[test]
    fn world_flood_preserves_older_sources_and_every_management_reply_in_time_order() {
        let mut input = String::from(
            "Tue Dec 22 01:00:00 2026 kern.info kernel: link is up\n\
             Tue Dec 22 01:00:01 2026 daemon.warn netifd: timeout\n\
             Tue Dec 22 01:00:02 2026 daemon.info dnsmasq: normal startup\n\
             Tue Dec 22 01:00:03 2026 daemon.info elysium-chat: started\n",
        );
        for second in 0..600 {
            input.push_str(&format!(
                "Tue Dec 22 02:{:02}:{:02} 2026 daemon.err world-core: world-timeout secret\n",
                second / 60,
                second % 60,
            ));
        }
        let replies = (0..48)
            .map(|id| NormalizedSystemEvent {
                id: format!("admin-{id}"),
                category: "management".into(),
                severity: AlertSeverity::Info,
                title: "登录控制台".into(),
                title_en: "Sign in to console".into(),
                detail: "HTTP 200".into(),
                recorded_at: Some("2026-12-22T01:00:04Z".into()),
                occurrences: 1,
            })
            .collect();
        let (events, sample) = collect(&input, Some((replies, true)));
        assert_eq!(sample.parsed_lines, 604);
        assert!(sample.management_available && sample.management_truncated);
        assert!(sample.display_truncated && !sample.log_window_full);
        assert_eq!(events.len(), MAX_NORMALIZED_EVENTS);
        assert!(
            events
                .windows(2)
                .all(|w| w[0].recorded_at >= w[1].recorded_at)
        );
        assert_eq!(
            events[0].recorded_at.as_deref(),
            Some("2026-12-22T02:09:59Z")
        );
        assert_eq!(
            events.iter().filter(|e| e.category == "management").count(),
            48
        );
        for source in ["Kernel", "netifd", "dnsmasq", "Chat", "World"] {
            assert!(events.iter().any(|e| e.detail == source));
        }
    }

    #[test]
    fn empty_full_and_unparseable_log_samples_remain_distinguishable() {
        let (events, empty) = collect("", Some((vec![], false)));
        assert!(events.is_empty() && empty.management_available);
        assert_eq!(empty.log_lines, 0);
        let (events, malformed) = collect("unparseable\ninvalid", None);
        assert!(events.is_empty() && !malformed.management_available);
        assert_eq!((malformed.log_lines, malformed.parsed_lines), (2, 0));
        let mut input = String::from("daemon.info dnsmasq: normal startup\n");
        input.push_str(
            &"Tue Dec 22 02:00:00 2026 daemon.err world-core: world-timeout secret\n"
                .repeat(MAX_LOG_LINES),
        );
        let (events, full) = collect(&input, None);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].occurrences, MAX_LOG_LINES as u32);
        assert!(full.log_window_full && !full.display_truncated);
        assert_eq!(full.parsed_lines, MAX_LOG_LINES);
    }

    #[test]
    fn repeated_events_are_bounded_and_invalid_times_are_never_invented() {
        let records = normalize_log_events(
            &"Tue Feb 29 24:01:00 2026 daemon.warn netifd: timeout\n".repeat(220),
        );
        assert_eq!(records.len(), 200);
        assert!(
            records
                .iter()
                .all(|e| e.occurrences == 1 && e.recorded_at.is_none())
        );
        assert_ne!(records[0].id, records[1].id);
    }
}
