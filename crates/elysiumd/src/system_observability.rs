use crate::contract::{AlertSeverity, HealthState, SnapshotSource, SystemSnapshot};
use serde::Serialize;
#[path = "system_events.rs"]
mod system_events;
#[path = "system_activity.rs"]
pub(crate) mod activity;
pub use system_events::normalize_log_events;

pub const MAX_NORMALIZED_EVENTS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SystemCondition {
    Healthy,
    Attention,
    Unavailable,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ManagedServiceState {
    Running,
    Stopped,
    NotInstalled,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedServiceSnapshot {
    pub id: String,
    pub label: String,
    pub state: ManagedServiceState,
    pub essential: bool,
}

#[derive(Debug, Clone)]
pub struct ManagedServiceObservation {
    pub id: &'static str,
    pub label: &'static str,
    pub state: ManagedServiceState,
    pub essential: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemCheckSnapshot {
    pub id: String,
    pub label: String,
    pub condition: SystemCondition,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalizedSystemEvent {
    pub id: String,
    pub severity: AlertSeverity,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub occurrences: u32,
    pub recorded_at: Option<String>,
    pub title_en: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemStatusSnapshot {
    pub schema_version: u8,
    pub source: SnapshotSource,
    pub observed_at_epoch_seconds: u64,
    pub condition: SystemCondition,
    pub summary: String,
    pub uptime_seconds: u64,
    pub checks: Vec<SystemCheckSnapshot>,
    pub services: Vec<ManagedServiceSnapshot>,
    pub events: Vec<NormalizedSystemEvent>,
    pub events_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_coverage: Option<EventCoverage>,
}

/// Counts refer to the current logread sample, not the lifetime of the device.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EventCoverage {
    pub log_lines: usize,
    pub parsed_lines: usize,
    pub log_window_full: bool,
    pub management_available: bool,
    pub management_truncated: bool,
    pub display_truncated: bool,
}

pub fn build_system_status(
    snapshot: &SystemSnapshot,
    observed_at_epoch_seconds: u64,
    cpu_count: usize,
    service_observations: Vec<ManagedServiceObservation>,
    log_output: &str,
) -> SystemStatusSnapshot {
    let services = service_observations
        .into_iter()
        .map(|service| ManagedServiceSnapshot {
            id: service.id.to_owned(),
            label: service.label.to_owned(),
            state: service.state,
            essential: service.essential,
        })
        .collect::<Vec<_>>();
    let checks = vec![
        resource_check(
            "memory",
            "运行内存",
            snapshot.resources.memory_used_bytes,
            snapshot.resources.memory_total_bytes,
        ),
        resource_check(
            "storage",
            "可用空间",
            snapshot.resources.storage_used_bytes,
            snapshot.resources.storage_total_bytes,
        ),
        load_check(snapshot.resources.load_average[0], cpu_count),
        network_check(snapshot.network.ipv4),
        service_check(&services),
    ];
    let condition = if checks.iter().any(|check| {
        matches!(
            check.condition,
            SystemCondition::Attention | SystemCondition::Unavailable
        )
    }) {
        SystemCondition::Attention
    } else if checks
        .iter()
        .all(|check| check.condition == SystemCondition::Healthy)
    {
        SystemCondition::Healthy
    } else {
        SystemCondition::Unknown
    };

    SystemStatusSnapshot {
        schema_version: 1,
        source: snapshot.source,
        observed_at_epoch_seconds,
        condition,
        summary: match condition {
            SystemCondition::Healthy => "系统运行正常，没有发现需要处理的问题。",
            SystemCondition::Attention => "发现需要留意的项目，请查看下方建议。",
            SystemCondition::Unavailable => "部分系统状态暂时无法读取。",
            SystemCondition::Unknown => "已读取部分状态，仍有项目等待确认。",
        }
        .to_owned(),
        uptime_seconds: snapshot.device.uptime_seconds,
        checks,
        services,
        events: normalize_log_events(log_output),
        events_available: true,
        event_coverage: None,
    }
}

fn resource_check(id: &str, label: &str, used: u64, total: u64) -> SystemCheckSnapshot {
    if total == 0 || used > total {
        return check(
            id,
            label,
            SystemCondition::Unavailable,
            "暂时无法确认使用情况",
        );
    }
    let percent = used.saturating_mul(100) / total;
    let (condition, detail) = if percent >= 90 {
        (
            SystemCondition::Attention,
            format!("已使用 {percent}%，建议尽快释放空间"),
        )
    } else {
        (
            SystemCondition::Healthy,
            format!("已使用 {percent}%，余量充足"),
        )
    };
    check(id, label, condition, detail)
}

fn load_check(load: f64, cpu_count: usize) -> SystemCheckSnapshot {
    if cpu_count == 0 || !load.is_finite() || load < 0.0 {
        return check(
            "load",
            "系统负载",
            SystemCondition::Unknown,
            "暂时无法判断负载水平",
        );
    }
    let threshold = cpu_count as f64 * 1.5;
    if load > threshold {
        check(
            "load",
            "系统负载",
            SystemCondition::Attention,
            "当前任务较多，系统响应可能变慢",
        )
    } else {
        check(
            "load",
            "系统负载",
            SystemCondition::Healthy,
            "当前负载处于正常范围",
        )
    }
}

fn network_check(state: HealthState) -> SystemCheckSnapshot {
    match state {
        HealthState::Online => check(
            "network",
            "基础网络",
            SystemCondition::Healthy,
            "外网地址已经就绪",
        ),
        HealthState::Degraded => check(
            "network",
            "基础网络",
            SystemCondition::Attention,
            "网络可用性有所下降",
        ),
        HealthState::Offline => check(
            "network",
            "基础网络",
            SystemCondition::Attention,
            "当前没有可用的外网地址",
        ),
        HealthState::Unknown => check(
            "network",
            "基础网络",
            SystemCondition::Unknown,
            "正在确认外网状态",
        ),
    }
}

fn service_check(services: &[ManagedServiceSnapshot]) -> SystemCheckSnapshot {
    let essential = services
        .iter()
        .filter(|service| service.essential)
        .collect::<Vec<_>>();
    if essential.iter().any(|service| {
        matches!(
            service.state,
            ManagedServiceState::Stopped | ManagedServiceState::NotInstalled
        )
    }) {
        return check(
            "services",
            "核心服务",
            SystemCondition::Attention,
            "至少一项核心服务没有正常运行",
        );
    }
    if essential.is_empty()
        || essential
            .iter()
            .any(|service| service.state == ManagedServiceState::Unknown)
    {
        return check(
            "services",
            "核心服务",
            SystemCondition::Unknown,
            "部分核心服务状态暂时未知",
        );
    }
    check(
        "services",
        "核心服务",
        SystemCondition::Healthy,
        "核心服务均在运行",
    )
}

fn check(
    id: impl Into<String>,
    label: impl Into<String>,
    condition: SystemCondition,
    detail: impl Into<String>,
) -> SystemCheckSnapshot {
    SystemCheckSnapshot {
        id: id.into(),
        label: label.into(),
        condition,
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::RuntimeSource;

    #[test]
    fn raw_log_content_is_replaced_with_bounded_categories() {
        let events = normalize_log_events(
            "daemon.warn netifd: password secret123 failed for 192.168.1.2\n\
             kern.err kernel: EXT4-fs error on /dev/sda2\n\
             daemon.info dnsmasq: normal startup",
        );
        let json = serde_json::to_string(&events).expect("events");
        assert_eq!(events.len(), 3);
        assert!(matches!(events[0].severity, AlertSeverity::Info));
        assert!(!json.contains("secret123"));
        assert!(!json.contains("192.168.1.2"));
        assert!(!json.contains("/dev/sda2"));
    }

    #[test]
    fn high_resource_use_and_stopped_core_service_require_attention() {
        let mut snapshot = RuntimeSource::Mock.snapshot().expect("snapshot");
        snapshot.resources.memory_used_bytes = 95;
        snapshot.resources.memory_total_bytes = 100;
        let status = build_system_status(
            &snapshot,
            1_700_000_000,
            4,
            vec![ManagedServiceObservation {
                id: "network",
                label: "网络连接",
                state: ManagedServiceState::Stopped,
                essential: true,
            }],
            "",
        );
        assert_eq!(status.condition, SystemCondition::Attention);
        assert!(
            status
                .checks
                .iter()
                .any(|check| check.id == "memory" && check.condition == SystemCondition::Attention)
        );
        assert!(
            status.checks.iter().any(
                |check| check.id == "services" && check.condition == SystemCondition::Attention
            )
        );
    }
}
