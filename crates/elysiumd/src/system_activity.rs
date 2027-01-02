//! Bounded, process-local record of selected management replies. No URLs,
//! parameters, account data, headers, payloads or arbitrary text are retained.
use super::{AlertSeverity, NormalizedSystemEvent};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_REPLIES: usize = 48;
struct Recent {
    replies: VecDeque<NormalizedSystemEvent>,
    truncated: bool,
}

impl Recent {
    fn push(&mut self, event: NormalizedSystemEvent) {
        if self.replies.len() == MAX_REPLIES {
            self.replies.pop_back();
            self.truncated = true;
        }
        self.replies.push_front(event);
    }
}

static RECENT: Mutex<Recent> = Mutex::new(Recent {
    replies: VecDeque::new(),
    truncated: false,
});

pub(crate) struct Action(&'static str, &'static str);

pub(crate) fn identify(method: &str, path: &str) -> Option<Action> {
    let route = path.split('?').next()?;
    if method == "DELETE" && route == "/api/v1/system/update/upload" {
        return Some(Action("移除暂存升级包", "Remove staged update"));
    }
    if method != "POST" {
        return None;
    }
    Some(match route.strip_prefix("/api/v1/")? {
        "auth/setup" => Action("初始化管理账号", "Set up admin account"),
        "auth/login" => Action("登录控制台", "Sign in to console"),
        "auth/logout" => Action("退出控制台", "Sign out of console"),
        "auth/credentials" => Action("修改登录信息", "Change login settings"),
        "network/diagnostics" => Action("网络检测", "Network diagnostics"),
        "network/change" => Action("修改端口分配", "Assign ports"),
        "network/change/connection" => Action("修改上网方式", "Change connection"),
        "network/change/uplinks" => Action("调整多线路设置", "Change uplinks"),
        "network/uplinks/reconnect" => Action("重新连接外网", "Reconnect uplink"),
        "network/uplinks/probe" => Action("检测单线多拨", "Test concurrent PPPoE sessions"),
        "network/uplinks/probe/cancel" => Action("停止多拨检测", "Stop PPPoE test"),
        "network/home" => Action("修改局域网设置", "Change LAN settings"),
        "network/access" => Action("修改访问规则", "Change access rules"),
        s if s.starts_with("network/change/") && s.ends_with("/undo") => {
            Action("撤销网络变更", "Undo network change")
        }
        s if s.starts_with("network/change/") && s.ends_with("/complete") => {
            Action("确认网络变更", "Confirm network change")
        }
        "system/locale" => Action("设置语言或时区", "Change language or time zone"),
        "system/ssh" => Action("修改 SSH 设置", "Change SSH settings"),
        "system/power" => Action("提交电源操作", "Request power action"),
        "system/restart" => Action("请求重启", "Request restart"),
        "ecosystem/updates/jobs" => Action("提交应用更新任务", "Submit app update jobs"),
        "ecosystem/updates/jobs/cancel" => Action("取消应用更新任务", "Cancel app update jobs"),
        "ecosystem/updates/world/check" => Action("检查 World 更新", "Check for World updates"),
        "ecosystem/updates/chat/check" => Action("检查 Chat 更新", "Check for Chat updates"),
        "ecosystem/updates/world/install" => Action("安装 World 更新", "Install World update"),
        "ecosystem/updates/chat/install" => Action("安装 Chat 更新", "Install Chat update"),
        "system/update/upload" => Action("上传升级包", "Upload update"),
        "system/update/task" => Action("提交升级任务", "Submit update task"),
        "storage/files/upload" => Action("上传文件", "Upload file"),
        "storage/capacity" => Action("提交容量调整", "Request storage resize"),
        "storage/repartition" => Action("提交磁盘分区操作", "Request repartition"),
        "world/import" => Action("导入 World 配置", "Import World profile"),
        "world/task" => Action("提交 World 配置任务", "Submit World configuration task"),
        "world/action" => Action("提交 World 操作", "Request World action"),
        "chat/actions/login" => Action("请求登录 QQ", "Request QQ sign-in"),
        "chat/actions/enable" => Action("启用自动回复", "Enable auto-replies"),
        "chat/actions/pause" => Action("暂停自动回复", "Pause auto-replies"),
        "chat/actions/stop-environment" => Action("停止 QQ 环境", "Stop QQ environment"),
        "chat/actions/refresh-qr" => Action("更新 QQ 登录码", "Refresh QQ login code"),
        "chat/actions/sync" => Action("同步 Chat 数据", "Sync Chat data"),
        "chat/actions/verify" => Action("验证模型连接", "Verify model connection"),
        "chat/actions/library-add" => Action("添加 Chat 素材", "Add Chat asset"),
        "chat/actions/library-remove" => Action("移除 Chat 素材", "Remove Chat asset"),
        "chat/clear-key" => Action("清除模型密钥", "Clear model key"),
        "chat/persona" => Action("修改 Chat 人设", "Change Chat persona"),
        "chat/contacts" => Action("修改 Chat 联系人", "Change Chat contacts"),
        "chat/config" => Action("修改 Chat 配置", "Change Chat settings"),
        "chat/rules" => Action("修改 Chat 规则", "Change Chat rules"),
        _ => return None,
    })
}

impl Action {
    fn event(&self, code: u16, recorded_at: String, id: u128) -> NormalizedSystemEvent {
        let (severity, zh, en) = match code {
            202 => (AlertSeverity::Info, "请求已受理", "request accepted"),
            200..=299 => (AlertSeverity::Info, "请求成功", "request succeeded"),
            401 | 403 => (AlertSeverity::Warning, "请求被拒绝", "request denied"),
            400..=499 => (AlertSeverity::Warning, "请求未受理", "request rejected"),
            _ => (AlertSeverity::Danger, "请求出错", "request error"),
        };
        NormalizedSystemEvent {
            id: format!("admin-{id}"),
            category: "management".into(),
            severity,
            title: format!("{}，{zh}", self.0),
            title_en: format!("{} · {en}", self.1),
            detail: format!("HTTP {code}"),
            recorded_at: Some(recorded_at),
            occurrences: 1,
        }
    }
    pub(crate) fn record(&self, status: u16) {
        let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            return;
        };
        let Some(at) = crate::provider::format_local_timestamp(now.as_secs() as i64) else {
            return;
        };
        if let Ok(mut recent) = RECENT.lock() {
            recent.push(self.event(status, format!("{at}Z"), now.as_nanos()));
        }
    }
}

pub(super) fn snapshot() -> Option<(Vec<NormalizedSystemEvent>, bool)> {
    let recent = RECENT.lock().ok()?;
    Some((recent.replies.iter().cloned().collect(), recent.truncated))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reports_management_eviction_only_after_an_actual_drop() {
        let mut recent = Recent {
            replies: VecDeque::new(),
            truncated: false,
        };
        let login = identify("POST", "/api/v1/auth/login").unwrap();
        for id in 0..MAX_REPLIES {
            recent.push(login.event(200, "2026-12-22T01:00:02Z".into(), id as u128));
        }
        assert!(!recent.truncated);
        recent.push(login.event(403, "2026-12-22T01:00:03Z".into(), 99));
        assert!(recent.truncated);
        assert_eq!(recent.replies.len(), MAX_REPLIES);
        assert_eq!(recent.replies.front().unwrap().id, "admin-99");
        assert_eq!(recent.replies.back().unwrap().id, "admin-1");
    }

    #[test]
    fn requests_never_expose_user_fields_or_claim_tasks_are_done() {
        assert!(identify("GET", "/api/v1/network/change").is_none());
        assert!(identify("POST", "/api/v1/chat/website").is_none());
        assert!(identify("POST", "/api/v1/unrecognized").is_none());
        assert!(identify("GET", "/api/v1/network/diagnostics").is_none());
        let diagnostic = identify("POST", "/api/v1/network/diagnostics")
            .unwrap()
            .event(200, "2026-12-22T01:00:02Z".into(), 40);
        assert_eq!(
            diagnostic.title_en,
            "Network diagnostics · request succeeded"
        );
        assert_eq!(diagnostic.detail, "HTTP 200");
        assert_eq!(
            identify("POST", "/api/v1/ecosystem/updates/jobs/cancel")
                .unwrap()
                .event(200, "2026-12-22T01:00:02Z".into(), 41)
                .title_en,
            "Cancel app update jobs · request succeeded"
        );
        let event = identify("POST", "/api/v1/network/change/private-id/undo?key=secret")
            .unwrap()
            .event(202, "2026-12-22T01:00:02Z".into(), 42);
        let data = serde_json::to_string(&event).unwrap();
        assert!(!data.contains("secret") && !data.contains("private-id"));
        assert_eq!(event.title_en, "Undo network change · request accepted");
        assert_eq!(event.detail, "HTTP 202");
        for route in [
            "/api/v1/storage/files/upload?file=secret",
            "/api/v1/world/task",
            "/api/v1/chat/contacts",
            "/api/v1/chat/persona",
        ] {
            let reply =
                identify("POST", route)
                    .unwrap()
                    .event(200, "2026-12-22T01:00:02Z".into(), 43);
            assert!(!serde_json::to_string(&reply).unwrap().contains("secret"));
        }
        assert!(identify("POST", "/api/v1/chat/actions/send").is_none());
        let login = identify("POST", "/api/v1/auth/login").unwrap().event(
            403,
            "2026-12-22T01:00:02Z".into(),
            43,
        );
        assert!(matches!(login.severity, AlertSeverity::Warning));
    }
}
