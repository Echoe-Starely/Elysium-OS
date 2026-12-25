//! Authenticated management of a platform subscription belonging to a QQ account and main contact.
use super::runtime::ReplyStatus;
use super::{Fault, Session, Settings, Store, Transactions, fail, parse, qq_id, storage, text};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "op",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Operation {
    Status {},
    Login {},
    LoginFrame {},
    LoginInput {
        input: Input,
    },
    Subscribe {
        interest: String,
        interval_seconds: u32,
        daily_quota: u16,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        main_uid: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        auto_action: Option<AutoAction>,
    },
    Pause {},
    Feedback {
        item_id: String,
        decision: String,
        #[serde(default)]
        reason: String,
    },
    Action {
        item_id: String,
        action: String,
        #[serde(default)]
        text: String,
        request_id: String,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum AutoAction {
    None,
    Comment,
    Share,
    Mention,
}

#[derive(Deserialize, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Input {
    Text { frame_id: String, text: String },
    Click { frame_id: String, x: f64, y: f64 },
    Key { frame_id: String, key: String },
    Scroll { frame_id: String, delta_y: i16 },
}

fn hex_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn item_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

impl Input {
    fn valid(&self) -> bool {
        let (id, valid) = match self {
            Self::Text {
                frame_id,
                text: value,
            } => (
                frame_id,
                !value.is_empty() && text(value, 4096) && !value.chars().any(char::is_control),
            ),
            Self::Click { frame_id, x, y } => (
                frame_id,
                (0.0..960.0).contains(x) && (0.0..720.0).contains(y),
            ),
            Self::Key { frame_id, key } => (
                frame_id,
                matches!(
                    key.as_str(),
                    "Enter"
                        | "Tab"
                        | "Backspace"
                        | "Delete"
                        | "Escape"
                        | "ArrowLeft"
                        | "ArrowRight"
                        | "ArrowUp"
                        | "ArrowDown"
                ),
            ),
            Self::Scroll { frame_id, delta_y } => (frame_id, (-1440..=1440).contains(delta_y)),
        };
        valid && hex_id(id)
    }
}

struct Request {
    account: String,
    platform: String,
    op: Operation,
}

impl Request {
    fn parse(mut body: Value) -> Result<Self, Fault> {
        let object = body.as_object_mut().ok_or_else(Fault::bad)?;
        let account: String = parse(object.remove("accountId").ok_or_else(Fault::bad)?)?;
        let platform: String = parse(object.remove("platform").ok_or_else(Fault::bad)?)?;
        if !qq_id(&account) || !matches!(platform.as_str(), "x" | "bilibili") {
            return Err(Fault::bad());
        }
        let op = parse(body)?;
        let valid = match &op {
            Operation::LoginInput { input } => input.valid(),
            Operation::Subscribe {
                interest,
                interval_seconds,
                daily_quota,
                main_uid,
                auto_action,
            } => {
                text(interest, 1000)
                    && (60..=604800).contains(interval_seconds)
                    && (1..=1000).contains(daily_quota)
                    && (main_uid.is_empty() || platform == "bilibili" && qq_id(main_uid))
                    && match auto_action {
                        None | Some(AutoAction::None) => true,
                        Some(AutoAction::Mention) => platform == "bilibili" && qq_id(main_uid),
                        Some(_) => platform == "bilibili",
                    }
            }
            Operation::Feedback {
                item_id: id,
                decision,
                reason,
            } => {
                item_id(id)
                    && matches!(decision.as_str(), "accepted" | "rejected" | "deferred")
                    && text(reason, 500)
            }
            Operation::Action {
                item_id: id,
                action,
                text: value,
                request_id,
            } => {
                platform == "bilibili"
                    && item_id(id)
                    && hex_id(request_id)
                    && text(value, 1000)
                    && match action.as_str() {
                        "comment" | "mention" => !value.trim().is_empty(),
                        "watch" | "share" => true,
                        _ => false,
                    }
            }
            _ => true,
        };
        if !valid {
            return Err(Fault::bad());
        }
        Ok(Self {
            account,
            platform,
            op,
        })
    }

    fn command(&self, main: &str) -> Value {
        let mut command = json!(self.op);
        command["accountId"] = json!(self.account);
        command["platform"] = json!(self.platform);
        command["expectedMainQq"] = json!(main);
        command
    }
}

fn main_contact<'a>(cfg: &'a Settings, account: &str) -> Result<&'a str, Fault> {
    let behavior = &cfg.rules.behavior;
    if !qq_id(account)
        || cfg.contacts.account_id != account
        || behavior.close_friend_account_id != account
        || !qq_id(&behavior.close_friend_qq)
        || !cfg.contacts.contains("private", &behavior.close_friend_qq)
    {
        return Err(fail(
            403,
            "target_not_allowed",
            "请从当前 QQ 账号的已授权好友中选择主账号。",
        ));
    }
    Ok(&behavior.close_friend_qq)
}

pub(super) fn restore_context(
    cfg: &Settings,
    live: &ReplyStatus,
    session: &dyn Session,
) -> Result<(), Fault> {
    let account = &live.qq.account_id;
    if live.needs_platform_context
        && live.qq.phase == "online"
        && main_contact(cfg, account).is_ok()
    {
        let mut config = cfg.worker_config();
        if !(cfg.verified && cfg.model.valid() && !cfg.model.model.trim().is_empty()) {
            config.as_object_mut().unwrap().remove("model");
        }
        session.reply_status(
            "platform-context",
            json!({"accountId":account, "config":config}),
        )?;
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Status {
    enabled: bool,
    logged_in: bool,
    queued: u64,
    failed: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    reconciling: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recent_items: Option<Vec<Item>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    actions: Option<Vec<Action>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    interest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    interval_seconds: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    daily_quota: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    main_uid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_action: Option<AutoAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    job_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    item_id: String,
    title: String,
    author: String,
    url: String,
    delivery_state: String,
    feedback: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Action {
    request_id: String,
    item_id: String,
    action: String,
    state: String,
    last_error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform_id: Option<String>,
}

fn public_error(error: &mut String) {
    // Earlier queues stored exception messages. Never return browser or model text.
    if !matches!(
        error.as_str(),
        "" | "quota_exceeded"
            | "quiet_hours"
            | "publication_uncertain"
            | "publication_rejected"
            | "publication_conflict"
            | "model_unavailable"
            | "model_timeout"
            | "model_response"
            | "model_summary"
            | "model_selection"
            | "account_missing"
            | "login_required"
            | "login_unconfirmed"
            | "session_changed"
            | "browser_unavailable"
            | "browser_recovery"
            | "material_unavailable"
            | "action_unconfirmed"
            | "delivery_unconfirmed"
    ) {
        *error = "platform_job_failed".into();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Frame {
    frame_id: String,
    width: u16,
    height: u16,
    image: String,
}

fn project(op: &Operation, value: Value) -> Result<Value, Fault> {
    if matches!(op, Operation::LoginFrame {} | Operation::LoginInput { .. }) {
        let frame: Frame = serde_json::from_value(value).map_err(|_| Fault::service())?;
        if !hex_id(&frame.frame_id)
            || (frame.width, frame.height) != (960, 720)
            || frame.image.len() > 4 * 1024 * 1024
        {
            return Err(Fault::service());
        }
        let png = frame
            .image
            .strip_prefix("data:image/png;base64,")
            .and_then(|encoded| super::media::raster("image/png", encoded))
            .ok_or_else(Fault::service)?;
        if png.get(16..24) != Some(&[0, 0, 3, 192, 0, 0, 2, 208][..]) {
            return Err(Fault::service());
        }
        return Ok(json!(frame));
    }
    let phase = if matches!(op, Operation::Login {}) {
        match value["phase"].as_str() {
            Some("authorized") => Some("authorized"),
            Some("authorization_pending") => Some("authorization_pending"),
            _ => return Err(Fault::service()),
        }
    } else {
        None
    };
    let mut status: Status = serde_json::from_value(value).map_err(|_| Fault::service())?;
    if status.interest.as_deref().is_some_and(|s| !text(s, 1000))
        || status
            .interval_seconds
            .is_some_and(|n| !(60..=604800).contains(&n))
        || status.daily_quota.is_some_and(|n| !(1..=1000).contains(&n))
        || status
            .main_uid
            .as_deref()
            .is_some_and(|s| !s.is_empty() && !qq_id(s))
        || status
            .job_state
            .as_deref()
            .is_some_and(|s| !matches!(s, "queued" | "running" | "done" | "failed" | "cancelled"))
    {
        return Err(Fault::service());
    }
    if let Some(items) = &mut status.recent_items {
        if items.len() > 12 {
            return Err(Fault::service());
        }
        for item in items {
            if !item_id(&item.item_id)
                || !text(&item.title, 1000)
                || !text(&item.author, 200)
                || !matches!(
                    item.feedback.as_str(),
                    "" | "accepted" | "rejected" | "deferred"
                )
                || !matches!(
                    item.delivery_state.as_str(),
                    "" | "observed"
                        | "queued"
                        | "failed"
                        | "delivered"
                        | "sending"
                        | "cancelled"
                        | "reconciling"
                        | "checking"
                )
            {
                return Err(Fault::service());
            }
            if ![
                "https://x.com/",
                "https://www.x.com/",
                "https://twitter.com/",
                "https://www.bilibili.com/",
            ]
            .iter()
            .any(|origin| item.url.starts_with(origin))
                || item.url.len() > 2048
                || item
                    .url
                    .chars()
                    .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
            {
                item.url.clear();
            }
        }
    }
    if let Some(actions) = &mut status.actions {
        if actions.len() > 12 {
            return Err(Fault::service());
        }
        for action in actions {
            if !hex_id(&action.request_id)
                || !item_id(&action.item_id)
                || action.platform_id.as_deref().is_some_and(|id| {
                    !(1..=20).contains(&id.len()) || !id.bytes().all(|b| b.is_ascii_digit())
                })
                || !matches!(
                    action.action.as_str(),
                    "comment" | "share" | "mention" | "watch"
                )
                || !matches!(
                    action.state.as_str(),
                    "queued" | "running" | "done" | "failed" | "cancelled"
                )
            {
                return Err(Fault::service());
            }
            public_error(&mut action.last_error);
        }
    }
    if let Some(error) = &mut status.last_error {
        public_error(error);
    }
    let mut public = json!(status);
    if let Some(phase) = phase {
        public["phase"] = json!(phase);
    }
    Ok(public)
}

pub(super) fn route(
    body: Value,
    store: &Store,
    session: &dyn Session,
    transactions: &Transactions,
) -> Result<Value, Fault> {
    execute(
        Request::parse(body)?,
        transactions,
        || store.load().map_err(storage),
        session,
        |data| session.platform(data),
    )
}

fn execute(
    req: Request,
    transactions: &Transactions,
    load: impl Fn() -> Result<Settings, Fault>,
    session: &dyn Session,
    send: impl FnOnce(Value) -> Result<Value, Fault>,
) -> Result<Value, Fault> {
    let grants = || {
        transactions
            .poll()?
            .ok_or_else(|| fail(409, "chat_busy", "Chat 正在更新设置，请稍后重试。"))
    };
    let main = {
        let _guard = grants()?;
        main_contact(&load()?, &req.account)?.to_owned()
    };
    let live = session.reply_status("reply-status", json!({}))?;
    if live.qq.phase != "online" || live.qq.account_id != req.account {
        return Err(fail(409, "session_changed", "QQ 账号已变化，请重新登录。"));
    }
    if live.needs_platform_context {
        let _guard = grants()?;
        let cfg = load()?;
        if main_contact(&cfg, &req.account)? != main {
            return Err(fail(409, "session_changed", "QQ 主账号已发生变化。"));
        }
        restore_context(&cfg, &live, session)?;
    }
    // Login may wait on the browser. Allow grant changes and other QQ operations meanwhile.
    let value = send(req.command(&main)).map_err(|error| {
        // Login input can include a password. Browser error strings are private.
        if let Fault::Action(status, code, _) = &error
            && matches!(
                req.op,
                Operation::Login {} | Operation::LoginFrame {} | Operation::LoginInput { .. }
            )
        {
            let public = match code.as_str() {
                "login_required"
                | "login_unconfirmed"
                | "website_stale_frame"
                | "website_focus"
                | "session_changed"
                | "platform_disabled"
                | "browser_unavailable" => code.as_str(),
                _ => "platform_login_failed",
            };
            return fail(*status, public, "登录页面暂不可用，请刷新登录画面后再试。");
        }
        error
    })?;
    let _guard = grants()?;
    let cfg = load()?;
    if main_contact(&cfg, &req.account)? != main {
        return Err(fail(409, "session_changed", "QQ 主账号已发生变化。"));
    }
    drop(_guard);
    project(&req.op, value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::chat_http::{runtime::Runtime, settings};
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::cell::RefCell;

    fn request(mut fields: Value) -> Result<Request, Fault> {
        fields["accountId"] = json!("123");
        if fields.get("platform").is_none() {
            fields["platform"] = json!("bilibili");
        }
        Request::parse(fields)
    }
    fn config() -> Settings {
        let mut cfg = settings::defaults();
        cfg.contacts.account_id = "123".into();
        cfg.contacts.friends = "456".into();
        cfg.rules.behavior.close_friend_account_id = "123".into();
        cfg.rules.behavior.close_friend_qq = "456".into();
        cfg.model.model = "fixture".into();
        cfg.api_key = "private-fixture-key".into();
        cfg
    }
    struct Worker {
        needs: bool,
        calls: RefCell<Vec<(String, Value)>>,
    }
    impl Session for Worker {
        fn start(&self) -> Result<(), Fault> {
            panic!("unexpected service start")
        }
        fn call(&self, _: &str, _: Value) -> Result<Runtime, Fault> {
            panic!("unexpected QQ call")
        }
        fn reply_status(&self, action: &str, data: Value) -> Result<ReplyStatus, Fault> {
            self.calls.borrow_mut().push((action.into(), data));
            Ok(serde_json::from_value(
                json!({"enabled":false,"qq":{"phase":"online","accountId":"123"},
                "needsPlatformContext": self.needs && action == "reply-status"}),
            )
            .unwrap())
        }
    }
    #[test]
    fn accepts_only_scoped_platform_commands_and_bounded_parameters() {
        let id = "a".repeat(32);
        for fields in [
            json!({"op":"status"}),
            json!({"op":"login"}),
            json!({"op":"pause"}),
            json!({"op":"subscribe","interest":"历史","intervalSeconds":60,"dailyQuota":1,"mainUid":"987"}),
            json!({"op":"feedback","itemId":"BV1","decision":"rejected","reason":"无关"}),
            json!({"op":"action","itemId":"BV1","action":"mention","text":"请看","requestId":id}),
        ] {
            assert!(request(fields.clone()).is_ok(), "{fields}");
        }
        for fields in [
            json!({"op":"status","platform":"qq"}),
            json!({"op":"login","credentials":{}}),
            json!({"op":"status","expectedMainQq":"999"}),
            json!({"op":"status","config":{}}),
            json!({"op":"subscribe","intervalSeconds":59,"dailyQuota":1,"interest":""}),
            json!({"op":"subscribe","intervalSeconds":604801,"dailyQuota":1,"interest":""}),
            json!({"op":"subscribe","intervalSeconds":60,"dailyQuota":1001,"interest":""}),
            json!({"op":"subscribe","intervalSeconds":60,"dailyQuota":1,"interest":"","mainUid":"012"}),
            json!({"op":"subscribe","platform":"x","intervalSeconds":60,"dailyQuota":1,"interest":"","mainUid":"123"}),
            json!({"op":"feedback","itemId":"../file","decision":"deferred"}),
            json!({"op":"feedback","itemId":"1","decision":"other"}),
            json!({"op":"action","itemId":"BV1","action":"comment","text":"","requestId":id}),
            json!({"op":"action","platform":"x","itemId":"1","action":"share","requestId":id}),
            json!({"op":"action","itemId":"BV1","action":"watch","requestId":"A".repeat(32)}),
        ] {
            assert!(request(fields.clone()).is_err(), "{fields}");
        }
    }

    #[test]
    fn login_input_is_tied_to_a_frame_and_fixed_viewport() {
        let id = "0123456789abcdef".repeat(2);
        let check = |input: Value| request(json!({"op":"loginInput","input":input})).is_ok();
        for input in [
            json!({"type":"click","x":959.5,"y":719,"frameId":id}),
            json!({"type":"text","text":"授权","frameId":id}),
            json!({"type":"key","key":"Enter","frameId":id}),
            json!({"type":"scroll","deltaY":-1440,"frameId":id}),
        ] {
            assert!(check(input));
        }
        for input in [
            json!({"type":"click","x":960,"y":0,"frameId":id}),
            json!({"type":"text","text":"\u{7f}","frameId":id}),
            json!({"type":"text","text":"a".repeat(4097),"frameId":id}),
            json!({"type":"key","key":"F12","frameId":id}),
            json!({"type":"scroll","deltaY":1441,"frameId":id}),
            json!({"type":"click","x":0,"y":0,"frameId":"old"}),
            json!({"type":"drag","x":0,"y":0,"frameId":id}),
            json!({"type":"key","key":"Enter","frameId":id,"script":"other"}),
        ] {
            assert!(!check(input));
        }
    }

    #[test]
    fn subscriptions_opt_into_one_bilibili_action_and_bind_mentions_to_a_main_uid() {
        let base =
            json!({"op":"subscribe","interest":"历史","intervalSeconds":3600,"dailyQuota":3});
        let req = request(base.clone()).unwrap();
        assert!(req.command("456").get("autoAction").is_none());
        let mut fields = base;
        for (platform, action, uid, valid) in [
            ("x", "none", "", true),
            ("x", "comment", "", false),
            ("x", "share", "", false),
            ("bilibili", "comment", "", true),
            ("bilibili", "share", "", true),
            ("bilibili", "mention", "", false),
            ("bilibili", "mention", "987", true),
            ("bilibili", "unknown", "", false),
        ] {
            fields["platform"] = json!(platform);
            fields["autoAction"] = json!(action);
            fields["mainUid"] = json!(uid);
            assert_eq!(request(fields.clone()).is_ok(), valid, "{fields}");
        }
        let status =
            json!({"enabled":true,"loggedIn":true,"queued":0,"failed":0,"autoAction":"share"});
        assert_eq!(
            project(&Operation::Status {}, status).unwrap()["autoAction"],
            "share"
        );
    }

    #[test]
    fn public_status_and_frames_exclude_credentials_and_raw_errors() {
        let status = json!({"enabled":true,"loggedIn":true,"queued":1,"failed":2,"phase":"authorized",
            "apiKey":"secret","sessionId":"private","cookies":{"private":1},"lastError":"raw private material"});
        let projected = project(&Operation::Login {}, status.clone()).unwrap();
        assert_eq!(
            projected,
            json!({"enabled":true,"loggedIn":true,"queued":1,"failed":2,"phase":"authorized","lastError":"platform_job_failed"})
        );
        assert!(
            project(&Operation::Status {}, status)
                .unwrap()
                .get("phase")
                .is_none()
        );
        let mut png = Vec::from(&b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\x03\xc0\0\0\x02\xd0"[..]);
        png.resize(33, 0);
        let mut raw = json!({"frameId":"a".repeat(32),"width":960,"height":720,
            "image":format!("data:image/png;base64,{}",STANDARD.encode(&png)),"sessionId":"secret"});
        assert!(
            project(&Operation::LoginFrame {}, raw.clone())
                .unwrap()
                .get("sessionId")
                .is_none()
        );
        png[22] = 1;
        raw["image"] = json!(format!("data:image/png;base64,{}", STANDARD.encode(png)));
        assert!(project(&Operation::LoginFrame {}, raw.clone()).is_err());
        raw["image"] = json!("data:image/svg+xml;base64,c2VjcmV0");
        assert!(project(&Operation::LoginFrame {}, raw).is_err());
    }

    #[test]
    fn activity_lists_are_bounded_and_project_source_feedback_and_action_state() {
        let item = json!({"itemId":"BV1","title":"标题","author":"作者","url":"https://www.bilibili.com/video/BV1",
            "deliveryState":"delivered","feedback":"accepted","cookies":"private"});
        let action = json!({"requestId":"a".repeat(32),"itemId":"BV1","action":"share","state":"failed",
            "lastError":"request containing private material","body":"private","platformId":"12345"});
        let mut status = json!({"enabled":true,"loggedIn":true,"queued":0,"failed":1,"reconciling":2,
            "recentItems":[item],"actions":[action]});
        let public = project(&Operation::Status {}, status.clone()).unwrap();
        assert_eq!(public["recentItems"][0]["deliveryState"], "delivered");
        assert_eq!(public["actions"][0]["lastError"], "platform_job_failed");
        assert_eq!(public["actions"][0]["platformId"], "12345");
        assert_eq!(public["reconciling"], 2);
        assert!(!public.to_string().contains("private"));
        let mut invalid = status.clone();
        invalid["actions"][0]["platformId"] = json!("arbitrary text");
        assert!(project(&Operation::Status {}, invalid).is_err());
        status["recentItems"][0]["url"] = json!("javascript:alert(1)");
        assert_eq!(
            project(&Operation::Status {}, status.clone()).unwrap()["recentItems"][0]["url"],
            ""
        );
        status["recentItems"] = json!(vec![item; 13]);
        assert!(project(&Operation::Status {}, status).is_err());
    }

    #[test]
    fn restores_verified_model_only_for_opted_in_current_authorized_account() {
        let worker = Worker {
            needs: true,
            calls: RefCell::default(),
        };
        let live = worker.reply_status("reply-status", json!({})).unwrap();
        let mut cfg = config();
        for verified in [false, true] {
            cfg.verified = verified;
            restore_context(&cfg, &live, &worker).unwrap();
            let calls = worker.calls.borrow();
            let (name, data) = calls.last().unwrap();
            assert_eq!(name, "platform-context");
            assert_eq!(data["accountId"], "123");
            assert_eq!(data["config"].get("model").is_some(), verified);
            assert_eq!(data.to_string().contains("private-fixture-key"), verified);
        }
        let baseline = worker.calls.borrow().len();
        let mut opted_out = worker.reply_status("platform-context", json!({})).unwrap();
        restore_context(&cfg, &opted_out, &worker).unwrap();
        opted_out.needs_platform_context = true;
        opted_out.qq.account_id = "789".into();
        restore_context(&cfg, &opted_out, &worker).unwrap();
        cfg.contacts.friends.clear();
        restore_context(&cfg, &live, &worker).unwrap();
        assert_eq!(worker.calls.borrow().len(), baseline + 1);
    }

    #[test]
    fn revoking_during_browser_io_suppresses_the_reply_and_cannot_block_qq_updates() {
        let cfg = RefCell::new(config());
        let gate = Transactions::new();
        let worker = Worker {
            needs: false,
            calls: RefCell::default(),
        };
        let result = execute(
            request(json!({"op":"loginFrame"})).unwrap(),
            &gate,
            || Ok(cfg.borrow().clone()),
            &worker,
            |data| {
                assert_eq!(data["expectedMainQq"], "456");
                let _writer = gate
                    .change()
                    .expect("login held the global write or grant lock");
                cfg.borrow_mut().contacts.friends.clear();
                Ok(json!({"sessionId":"secret"}))
            },
        );
        assert!(matches!(result,Err(Fault::Action(403,code,_)) if code == "target_not_allowed"));
        let calls = worker.calls.borrow().len();
        assert!(
            execute(
                request(json!({"op":"login"})).unwrap(),
                &gate,
                || Ok(cfg.borrow().clone()),
                &worker,
                |_| panic!("revoked request reached the platform worker")
            )
            .is_err()
        );
        assert_eq!(worker.calls.borrow().len(), calls);
    }
}
