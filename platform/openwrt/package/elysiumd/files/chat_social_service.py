"""Worker-owned subscriptions with serialized scheduling and independent status/pause access."""
import asyncio
import hashlib
import json
import re
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from chat_behavior import quiet_at
from chat_social_bridge import BrowserRpcBridge, UnixJsonRpcTransport
from chat_social_model import ChatSocialModel
from chat_social_qq import WorkerQQDelivery
from chat_social_runtime import ADAPTERS, MAX_RETRIES, PUBLIC_ACTIONS, CredentialVault, SocialError, SocialRuntime, SocialStore


_CANCEL_UNSENT_ACTIONS = """UPDATE social_jobs SET status='cancelled',last_error=''
    WHERE kind='auto_action' AND (status='queued' OR (status='failed' AND last_error IN
        ('platform_paused','browser_unavailable','browser_login_busy','publication_unavailable')))
    AND coalesce(json_extract(payload,'$.reconcileOnly'),0)=0"""


def _number(data, key, low, high):
    value = data.get(key)
    if type(value) is not int or not low <= value <= high:
        raise SocialError("settings_invalid", f"{key} 超出可用范围。")
    return value


def _string(data, key, maximum, default=""):
    value = data.get(key, default)
    if not isinstance(value, str) or len(value) > maximum:
        raise SocialError("settings_invalid", f"{key} 格式无效。")
    return value.strip()


class PlatformService:
    error_type = SocialError

    def __init__(self, worker, complete, directory, vault, browser, now=time.time):
        self.worker = worker
        self.complete = complete
        self.directory = Path(directory)
        self.vault = vault
        self.browser = browser
        self.now = lambda: int(now())
        self.loop = asyncio.get_running_loop()
        self.executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="chat-platform")
        self.controls = ThreadPoolExecutor(max_workers=1, thread_name_prefix="chat-subscription")
        self.lock = asyncio.Lock()
        self.subscription_changes = asyncio.Lock()
        self.pause_revision = {}
        self.paused = set()
        self.settings = None
        self.databases = {}
        self.active_owner = None
        self.deliveries = {platform: WorkerQQDelivery(worker, lambda p=platform: self._delivery_binding(p))
                           for platform in ADAPTERS}

    @classmethod
    def installed(cls, worker, complete, data_dir, secrets_dir):
        browser = BrowserRpcBridge(UnixJsonRpcTransport(
            "/run/elysium-chat/browser/social.sock", timeout=60, expected_uid=10003))
        return cls(worker, complete, data_dir, CredentialVault(secrets_dir / "website-key"), browser)

    def binding(self):
        settings = self.settings or {}
        behavior = settings.get("rules", {}).get("behavior", {})
        bot, target = behavior.get("closeFriendAccountId"), behavior.get("closeFriendQq")
        if not all(isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value)
                   for value in (bot, target)):
            return "", ""
        if (self.worker.account != bot or (self.worker.login or {}).get("phase") != "online"
                or not self.worker.authorized("private", target)):
            return "", ""
        return bot, target

    def context(self, config):
        # Only the authenticated management host supplies the current model and grants.
        self.settings = config

    def _delivery_binding(self, platform):
        owner = self.binding()
        return ("", "") if (owner, platform) in self.paused else owner

    def _model_config(self, owner, platform):
        if self.binding() != owner or not self.settings or not self.settings.get("model"):
            raise SocialError("model_unavailable", "社交任务的模型或主号授权暂不可用。")
        if (owner, platform) in self.paused:
            raise SocialError("platform_paused", "平台订阅已暂停。")
        return self.settings["model"]

    async def _check_owner(self, owner, platform, scheduled=False):
        if self.binding() != owner:
            raise SocialError("session_changed", "主号绑定已变化。")
        if scheduled and quiet_at(self.settings["rules"], self.now()):
            raise SocialError("quiet_hours", "当前处于 Chat 免打扰时段。")
        if scheduled and (owner, platform) in self.paused:
            raise SocialError("platform_paused", "平台订阅已暂停。")

    def _location(self, owner, platform):
        profile = "qq-{}-{}".format(*owner)
        return profile, self.directory / f"social-{profile}-{platform}.sqlite"

    def _open(self, owner, platform, create):
        # Files partition login credentials, subscriptions and outbox by the actual QQ pair.
        # Browser profile IDs use the same partition, including after a main-account switch.
        if owner != self.active_owner:
            self._close_databases()
            self.active_owner = owner
        profile, path = self._location(owner, platform)
        if path in self.databases:
            return self.databases[path]
        if not create and not path.is_file():
            return None
        db = sqlite3.connect(path)
        try:
            store = SocialStore(db, self.vault, local_calendar=True)
            db.execute("""CREATE TABLE IF NOT EXISTS subscription(
                id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL, settings TEXT NOT NULL)""")

            async def forward(check_only, args):
                await self._check_owner(owner, platform, scheduled=not check_only)
                delivery = self.deliveries[platform]
                handler = delivery.reconcile if check_only else delivery
                return await handler(*args)

            def forward_to_worker(check_only, args):
                return asyncio.run_coroutine_threadsafe(forward(check_only, args), self.loop).result()

            service = self
            class AccountBrowser:
                # Check live QQ grants on their event loop before each remote operation,
                # including a retry after the browser was restarted.
                def __getattr__(self, method):
                    call = getattr(service.browser, method)
                    def authorized_call(*args):
                        scheduled = method in ("snapshot", "material", "action")
                        asyncio.run_coroutine_threadsafe(service._check_owner(owner, platform, scheduled), service.loop).result()
                        return call(*args)
                    return authorized_call

            runtime = SocialRuntime(store, AccountBrowser(), None, self.now,
                                    deliver_with_key=lambda *args: forward_to_worker(False, args),
                                    reconcile_with_key=lambda *args: forward_to_worker(True, args))
            model = ChatSocialModel(self.complete, lambda: self._model_config(owner, platform), self.loop,
                                    feedback=lambda: store.recent_feedback(platform, profile, "qq:" + owner[1]))
            if platform == "bilibili":
                self._recover_public_outages(store, profile, "qq:" + owner[1])
        except BaseException:
            db.close()
            raise
        result = runtime, model, profile
        self.databases[path] = result
        return result

    def _recover_public_outages(self, store, profile, destination):
        """Revisit interrupted publications from workers with a finite outage retry limit."""
        db = store.db
        subscription = db.execute("SELECT settings FROM subscription WHERE id=1 AND enabled=1").fetchone()
        if not subscription or (store.account("bilibili", profile) or {}).get("state") != "ready":
            return
        jobs = db.execute("""SELECT id,kind,payload,last_error FROM social_jobs WHERE platform='bilibili'
            AND account_id=? AND kind IN ('action','auto_action') AND status='failed' AND attempts>=?
            AND last_error IN ('browser_unavailable','browser_login_busy','publication_unavailable')""",
                          (profile, MAX_RETRIES)).fetchall()
        if not jobs:
            return
        credential = store.credential("bilibili", profile)
        if not credential.get("identity") or not credential.get("sessionId"):
            return
        settings = json.loads(subscription[0])
        with db:
            for job_id, kind, encoded, failure in jobs:
                try:
                    plan = json.loads(encoded)
                except (ValueError, RecursionError):
                    continue
                if not isinstance(plan, dict) or not re.fullmatch(r"[0-9a-f]{32}", job_id):
                    continue
                action, item = plan.get("action"), plan.get("itemId")
                if (action not in PUBLIC_ACTIONS or not isinstance(item, str) or not item
                        or not isinstance(plan.get("executionId"), str)
                        or not re.fullmatch(r"exec:[a-f0-9]{32}", plan["executionId"])
                        or not isinstance(plan.get("text"), str) or not plan["text"].strip()):
                    continue
                uid = plan.get("mainUid", "")
                if (uid != settings.get("mainUid", "") or (action == "mention" and not re.fullmatch(r"[1-9][0-9]{0,19}", uid))
                        or (kind == "auto_action" and action != settings.get("autoAction", "none"))):
                    continue
                allowed = db.execute("""SELECT 1 FROM social_outbox o WHERE platform='bilibili' AND account_id=?
                    AND item_id=? AND destination=? AND status<>'cancelled' AND NOT EXISTS (
                    SELECT 1 FROM social_feedback f WHERE (f.platform,f.account_id,f.item_id,f.destination)
                    =(o.platform,o.account_id,o.item_id,o.destination) AND f.decision IN ('rejected','deferred'))""",
                                     (profile, item, destination)).fetchone()
                if not allowed:
                    continue
                # Older socket clients used the same error before connect and
                # after a write. Only the original receipt may settle that case.
                if failure == "browser_unavailable":
                    plan["reconcileOnly"] = True
                db.execute("""UPDATE social_jobs SET status='queued',next_at=?,payload=?,last_error=?
                    WHERE id=? AND status='failed'""", (self.now(), json.dumps(plan, ensure_ascii=False),
                    "publication_uncertain" if plan.get("reconcileOnly") else "", job_id))

    def _operate(self, owner, platform, op, data):
        entry = self._open(owner, platform, op in {"login", "subscribe"})
        if entry is None:
            if op == "tick":
                return
            raise SocialError("account_missing", "请先登录平台账号。")
        runtime, model, profile = entry
        store, db = runtime.store, runtime.store.db
        row = db.execute("SELECT enabled,settings FROM subscription WHERE id=1").fetchone()
        enabled = bool(row and row[0])
        settings = json.loads(row[1]) if row else {}
        ready = (store.account(platform, profile) or {}).get("state") == "ready"
        phase = None
        destination = "qq:" + owner[1]
        if op == "tick":
            if enabled:
                if ready and data.get("modelReady"):
                    runtime.run_once(model, limit=1)
                if db.execute("SELECT enabled FROM subscription WHERE id=1").fetchone()[0]:
                    runtime.deliver_due(limit=4)
            return
        if op == "login":
            auth = runtime.login(platform, profile)
            ready = auth.get("state") == "ready"
            phase = "authorized" if ready else "authorization_pending"
            if ready and platform == "bilibili":
                self._recover_public_outages(store, profile, destination)
        elif op in ("loginFrame", "loginInput"):
            if op == "loginInput" and not isinstance(data.get("input"), dict):
                raise SocialError("action_invalid", "登录操作格式无效。")
            return runtime.browser.login_view(platform, profile, data.get("input") if op == "loginInput" else None)
        elif op == "subscribe":
            if not ready:
                raise SocialError("account_missing", "请先登录平台账号。")
            interval = _number(data, "intervalSeconds", 60, 604800)
            quota = _number(data, "dailyQuota", 1, 1000)
            uid = _string(data, "mainUid", 20)
            if uid and (platform != "bilibili" or not re.fullmatch(r"[1-9][0-9]{0,19}", uid)):
                raise SocialError("settings_invalid", "B 站主号 UID 无效。")
            mode = data.get("autoAction", "none")
            if (mode not in ("none", "comment", "share", "mention") or (mode != "none" and platform != "bilibili")
                    or (mode == "mention" and not uid)):
                raise SocialError("settings_invalid", "自动公开操作需要选择有效的 B 站操作，提醒主号还需填写 UID。")
            new_settings = dict(interest=_string(data, "interest", 1000), intervalSeconds=interval,
                                dailyQuota=quota, mainUid=uid)
            if platform == "bilibili":
                new_settings["autoAction"] = mode
            # A deterministic job ID lets recovery repair an interrupted first subscription.
            job_id = hashlib.sha256(f"{profile}/{platform}/observe".encode()).hexdigest()[:32]
            payload = {"destination": destination, "interest": new_settings["interest"],
                       "intervalSeconds": interval, "quota": quota, "mainUid": uid, "autoAction": mode}
            store.schedule(platform, profile, "observe", payload, self.now(), job_id)
            with db:
                db.execute(_CANCEL_UNSENT_ACTIONS + """
                    AND (coalesce(json_extract(payload,'$.action'),'')<>?
                         OR coalesce(json_extract(payload,'$.mainUid'),'')<>?
                         OR EXISTS (SELECT 1 FROM social_feedback f WHERE f.platform=social_jobs.platform
                            AND f.account_id=social_jobs.account_id AND f.destination=?
                            AND f.item_id=json_extract(social_jobs.payload,'$.itemId')
                            AND f.decision IN ('rejected','deferred')))""", (mode, uid, destination))
                if settings != new_settings or not enabled:
                    job = json.loads(db.execute("SELECT payload FROM social_jobs WHERE id=?", (job_id,)).fetchone()[0])
                    db.execute("""UPDATE social_jobs SET payload=?,status='queued',attempts=0,next_at=?,last_error=''
                                  WHERE id=?""", (json.dumps({**job, **payload}), self.now(), job_id))
                db.execute("INSERT OR REPLACE INTO subscription VALUES(1,1,?)", (json.dumps(new_settings),))
                # A job interrupted before dispatch keeps its original key and draft.
                db.execute("""UPDATE social_jobs SET status='queued',attempts=max(0,attempts-1),last_error='',next_at=?
                              WHERE status IN ('queued','failed') AND last_error='platform_paused'""", (self.now(),))
                # Configuring today's cap preserves any usage already incurred.
                db.execute("""UPDATE social_quota SET quota=? WHERE platform=? AND account_id=?
                              AND kind IN ('model','action') AND day=?""", (quota, platform, profile, store._day(self.now())))
            enabled, settings = True, new_settings
            if platform == "bilibili":
                self._recover_public_outages(store, profile, destination)
        elif op == "feedback":
            item_id = _string(data, "itemId", 128)
            if not store.item(platform, profile, item_id):
                raise SocialError("item_missing", "没有发现这条内容。")
            with db:
                if data.get("decision") in ("rejected", "deferred"):
                    db.execute(_CANCEL_UNSENT_ACTIONS + " AND json_extract(payload,'$.itemId')=?", (item_id,))
                store.record_feedback(platform, profile, item_id, destination, data.get("decision"),
                                      _string(data, "reason", 500), self.now())
        elif op == "action":
            if not enabled or platform != "bilibili" or data.get("action") not in ("watch", "comment", "share", "mention"):
                raise SocialError("action_invalid", "请先启用 B 站订阅并选择可用操作。")
            item_id = _string(data, "itemId", 128)
            if store.item(platform, profile, item_id) is None:
                raise SocialError("item_missing", "没有发现这条视频。")
            action = data["action"]
            body = _string(data, "text", 1000)
            if action in ("comment", "mention") and not body or action == "mention" and not settings["mainUid"]:
                raise SocialError("action_invalid", "请填写正文，并为提醒设置 B 站主号 UID。")
            job_id = _string(data, "requestId", 32)
            if not re.fullmatch(r"[0-9a-f]{32}", job_id):
                raise SocialError("action_invalid", "平台操作需要稳定的请求编号。")
            args = dict(action=action, text=body, itemId=item_id, mainUid=settings["mainUid"],
                        quota=settings["dailyQuota"])
            prior = db.execute("SELECT kind,payload FROM social_jobs WHERE id=?", (job_id,)).fetchone()
            if prior and (prior[0] != "action" or any(json.loads(prior[1]).get(k) != args[k]
                                                      for k in ("action", "text", "itemId", "mainUid"))):
                raise SocialError("action_invalid", "请求编号已经用于其他操作。")
            store.schedule(platform, profile, "action", args, self.now(), job_id)
        else:
            raise SocialError("action_invalid", "无效的平台操作。")
        with db:
            db.execute("BEGIN")
            return self._status(db, owner, platform, profile, phase)

    @staticmethod
    def _status(db, owner, platform, profile, phase=None):
        # All projections belong to one transaction, including the subscription bit.
        row = db.execute("SELECT enabled,settings FROM subscription WHERE id=1").fetchone()
        enabled, settings = (bool(row[0]), json.loads(row[1])) if row else (False, {})
        account = db.execute("SELECT state FROM social_accounts WHERE platform=? AND account_id=?", (platform, profile)).fetchone()
        ready = bool(account and account[0] == "ready")
        destination = "qq:" + owner[1]
        counters = dict(db.execute("SELECT status,count(*) FROM social_outbox GROUP BY status"))
        result = {"enabled": enabled, "loggedIn": ready, "reconciling": counters.get("reconciling", 0) + counters.get("checking", 0),
                  "queued": counters.get("queued", 0), "failed": counters.get("failed", 0), **settings}
        if phase is not None:
            result["phase"] = phase
        job = db.execute("SELECT next_at,last_error,status FROM social_jobs WHERE kind='observe'").fetchone()
        if job:
            result.update(nextAt=job[0], lastError=job[1], jobState=job[2])
        recent = db.execute("""SELECT i.item_id,coalesce(nullif(i.title,''),substr(i.text,1,160)),i.author,i.url,
                                      coalesce(o.status,''),coalesce(f.decision,'')
                               FROM social_items i LEFT JOIN social_outbox o USING(platform,account_id,item_id)
                               LEFT JOIN social_feedback f ON f.platform=i.platform AND f.account_id=i.account_id
                                    AND f.item_id=i.item_id AND f.destination=?
                               WHERE i.platform=? AND i.account_id=? AND (o.destination IS NULL OR o.destination=?)
                               ORDER BY i.first_seen DESC, i.rowid DESC LIMIT 12""", (destination, platform, profile, destination))
        fields = ("itemId", "title", "author", "url", "deliveryState", "feedback")
        result["recentItems"] = [dict(zip(fields, row)) for row in recent]
        actions = db.execute("""SELECT id,payload,status,last_error FROM social_jobs WHERE kind IN ('action','auto_action')
                                AND platform=? AND account_id=? ORDER BY rowid DESC LIMIT 12""", (platform, profile))
        result["actions"] = []
        for job_id, payload, state, error in actions:
            action = json.loads(payload)
            result["actions"].append(dict(requestId=job_id, itemId=action.get("itemId"), action=action.get("action"),
                                          state=state, lastError=error))
            if state == "done" and action.get("platformId"):
                result["actions"][-1]["platformId"] = action["platformId"]
        return result

    def _control(self, owner, platform, op):
        profile, path = self._location(owner, platform)
        empty = {"enabled": False, "loggedIn": False, "queued": 0, "failed": 0, "reconciling": 0,
                 "recentItems": [], "actions": []}
        if not path.is_file():
            if op == "pause":
                raise SocialError("account_missing", "请先登录平台账号。")
            return empty
        mode = "rw" if op == "pause" else "ro"
        db = sqlite3.connect(path.resolve().as_uri() + "?mode=" + mode, uri=True, timeout=2)
        try:
            with db:
                db.execute("BEGIN IMMEDIATE" if op == "pause" else "BEGIN")
                if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='subscription'").fetchone():
                    return empty
                if op == "pause":
                    asyncio.run_coroutine_threadsafe(self._check_owner(owner, platform), self.loop).result()
                    db.execute("UPDATE subscription SET enabled=0 WHERE id=1")
                return self._status(db, owner, platform, profile)
        finally:
            db.close()

    async def _pause(self, owner, platform, revision):
        key = (owner, platform)
        async with self.subscription_changes:
            await self._check_owner(owner, platform)
            was_paused = key in self.paused
            self.paused.add(key)
            try:
                return await self.loop.run_in_executor(self.controls, self._control, owner, platform, "pause")
            except Exception:
                if not was_paused and self.pause_revision.get(key) is revision:
                    self.paused.discard(key)
                raise

    async def _subscribe(self, owner, platform, data, revision):
        key = (owner, platform)
        async with self.subscription_changes:
            if self.pause_revision.get(key) is not revision:
                raise SocialError("platform_paused", "更新的暂停操作已生效。")
            await self._check_owner(owner, platform)
            result = await self.loop.run_in_executor(self.executor, self._operate, owner, platform, "subscribe", data)
            if self.pause_revision.get(key) is revision:
                self.paused.discard(key)
            return result

    async def command(self, data):
        platform, op = data.get("platform"), data.get("op")
        if not isinstance(platform, str) or platform not in ADAPTERS or op not in (
                "login", "loginInput", "loginFrame", "subscribe", "pause", "status", "feedback", "action"):
            raise SocialError("action_invalid", "无效的平台操作。")
        owner = self.binding()
        if not owner[0] or (data.get("accountId"), data.get("expectedMainQq")) != owner:
            raise SocialError("session_changed", "请登录绑定的 QQ 机器人并授权主号。")
        key = (owner, platform)
        revision = self.pause_revision.get(key)
        if op in ("status", "pause"):
            if op == "pause":
                revision = self.pause_revision[key] = object()
                # Complete the short persistent write even if the client disconnects.
                result = await asyncio.shield(self._pause(owner, platform, revision))
            else:
                result = await self.loop.run_in_executor(self.controls, self._control, owner, platform, "status")
            await self._check_owner(owner, platform)
            return result
        # An input tied to a screenshot must not execute minutes later, after a
        # model round has held the scheduler and the caller has already timed out.
        try:
            await asyncio.wait_for(self.lock.acquire(), timeout=4)
        except asyncio.TimeoutError:
            raise SocialError("platform_busy", "平台任务正在运行，请稍后重试。") from None
        try:
            if owner != self.binding():
                raise SocialError("session_changed", "主号绑定已变化。")
            if op == "subscribe":
                result = await asyncio.shield(self._subscribe(owner, platform, data, revision))
            else:
                result = await self.loop.run_in_executor(self.executor, self._operate, owner, platform, op, data)
            if owner != self.binding():
                raise SocialError("session_changed", "主号绑定已变化。")
            return result
        finally:
            self.lock.release()

    async def tick(self):
        for platform in ADAPTERS:
            async with self.lock:
                owner = self.binding()
                if owner[0] and not quiet_at(self.settings["rules"], self.now()):
                    ready = bool(((self.settings or {}).get("model") or {}).get("model"))
                    await self.loop.run_in_executor(self.executor, self._operate, owner, platform, "tick", {"modelReady": ready})

    async def serve(self):
        while True:
            try:
                await self.tick()
            except Exception:
                self.worker.log("平台订阅读取失败，将在下次调度时重试。", "error")
            await asyncio.sleep(5)

    def _close_databases(self):
        for runtime, _, _ in self.databases.values():
            runtime.store.db.close()
        self.databases.clear()

    async def close(self):
        await self.loop.run_in_executor(self.executor, self._close_databases)
        self.executor.shutdown(wait=False)
        self.controls.shutdown(wait=False)
