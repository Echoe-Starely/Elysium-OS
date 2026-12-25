"""Platform commands through the QQ worker, with offline browser, model and OneBot."""
import asyncio
import json
import ctypes.util
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

FILES = Path(__file__).resolve().parents[1] / "platform/openwrt/package/elysiumd/files"
sys.path.insert(0, str(FILES))
from chat_social_service import PlatformService
from chat_social_runtime import CredentialVault, MAX_RETRIES, SocialError
from test_social_qq import OfflineBot
from test_social_runtime import FakeBrowser, FakeVault
from worker import Failure, History, Worker, run_browser_network


class LoginBrowser(FakeBrowser):
    def __init__(self):
        super().__init__({"items": [{"id": "42", "text": "关注动态", "author": "maker",
                                     "url": "https://x.com/maker/status/42"}]})
        self.authorized = False

    def login(self, platform, account):
        if self.authorized:
            return {"phase": "authorized", "sessionId": "fixture-session"}
        return {"phase": "authorization_pending"}

    def login_view(self, platform, account, action):
        if action and action.get("type") == "click":
            self.authorized = True
        return {"frameId": "a" * 32}


class PlatformServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.clock = 1000
        self.vault = FakeVault()
        self.browser = LoginBrowser()
        self.bot = OfflineBot()
        self.model_inputs = []
        self.model_hook = None
        self.public_text = ""
        self.open_worker()

    def open_worker(self):
        self.history = History(str(self.directory / "chat.sqlite"))
        self.worker = Worker(self.history, self.bot, None)
        self.worker.account = "900"
        self.worker.directory = {("private", "100"): {}, ("private", "200"): {}}
        self.worker.login = {"phase": "online"}

    async def start_service(self, main="100", verified=True):
        if self.worker.social_runtime is None:
            async def completion(config, messages):
                document = json.loads(messages[-1]["content"])
                self.model_inputs.append(document)
                if self.model_hook:
                    await self.model_hook(messages, document)
                if "candidates" in document:
                    return json.dumps([document["candidates"][0]["id"]]), 1
                if "公开交流" in messages[0]["content"]:
                    return json.dumps({"text": self.public_text}, ensure_ascii=False), 1
                return "夹具摘要", 1

            self.worker.social_runtime = PlatformService(self.worker, completion, self.directory,
                                                        self.vault, self.browser, now=lambda: self.clock)
        config = {"contacts": {"accountId": "900", "friends": "100 200"},
                  "rules": {"behavior": {"closeFriendAccountId": "900", "closeFriendQq": main}}}
        if verified:
            config["model"] = {"model": "fixture"}
        await self.worker.action("platform-context", {"accountId": "900", "config": config})

    async def close_worker(self):
        if self.worker.social_runtime is not None:
            await self.worker.social_runtime.close()
        self.history.db.close()

    async def asyncTearDown(self):
        await self.close_worker()

    async def command(self, op, **kwargs):
        return await self.worker.action("platform", {"platform": "x", "accountId": "900", "expectedMainQq": "100",
                                                     "op": op, **kwargs})

    async def subscribe(self):
        return await self.command("subscribe", interest="制造", intervalSeconds=60, dailyQuota=3)

    async def test_optional_browser_socket_failure_leaves_qq_online(self):
        serve = AsyncMock(side_effect=[PermissionError("fixture socket"), None])
        with patch("worker.asyncio.sleep", new_callable=AsyncMock) as retry:
            await run_browser_network(self.worker, serve)
        retry.assert_awaited_once_with(2)
        self.assertEqual(serve.await_count, 2)
        self.assertEqual((await self.worker.action("reply-status", {}))["qq"]["phase"], "online")

    async def test_subscription_login_model_delivery_and_restart(self):
        with self.assertRaises(Failure) as disabled:
            await self.command("status")
        self.assertEqual(disabled.exception.code, "platform_disabled")
        await self.start_service()
        with self.assertRaises(Failure) as missing:
            await self.subscribe()
        self.assertEqual(missing.exception.code, "account_missing")
        self.assertFalse((await self.command("login"))["loggedIn"])
        await self.command("loginFrame")
        await self.command("loginInput", input={"type": "click", "frameId": "a" * 32, "x": 20, "y": 20})
        result = await self.command("login")
        self.assertEqual(result["phase"], "authorized")
        self.assertNotIn("sessionId", result)
        self.assertTrue((await self.subscribe())["enabled"])
        self.browser.fail_snapshot = True
        await self.worker.social_runtime.tick()
        self.assertEqual(self.browser.refresh_calls, 1)
        self.assertEqual(len(self.model_inputs), 2)
        self.assertEqual(self.bot.sends, 1)
        self.assertIn("夹具摘要", self.bot.messages[0]["message"][0]["data"]["text"])
        self.assertIn("https://x.com/maker/status/42", self.bot.messages[0]["message"][0]["data"]["text"])
        self.assertEqual(self.bot.messages[0]["target_id"], "100")
        await self.close_worker()
        self.open_worker()
        await self.start_service()
        self.clock += 61
        await self.worker.social_runtime.tick()
        self.assertTrue((await self.command("status"))["loggedIn"])
        self.assertEqual(self.bot.sends, 1)
        self.assertEqual(len(self.model_inputs), 2)
        self.assertFalse((await self.command("pause"))["enabled"])
        self.browser.snapshot_value["items"][0]["id"] = "43"
        self.clock += 61
        await self.worker.social_runtime.tick()
        self.assertEqual(len(self.model_inputs), 2)

    @unittest.skipUnless(ctypes.util.find_library("sodium"), "libsodium required for native credential check")
    async def test_native_vault_reopens_with_same_owner_and_rejects_cross_owner(self):
        key = self.directory / "website-key"
        key.write_text("ca" * 32, encoding="ascii")
        self.vault = CredentialVault(key)
        await self.start_service()
        self.browser.authorized = True
        await self.command("login")
        await self.subscribe()
        await self.close_worker()
        self.open_worker()
        self.vault = CredentialVault(key)
        await self.start_service()
        await self.worker.social_runtime.tick()
        self.assertEqual(self.bot.sends, 1)
        db = sqlite3.connect(next(self.directory.glob("social-*.sqlite")))
        try:
            blob, = db.execute("SELECT credential FROM social_accounts").fetchone()
        finally:
            db.close()
        self.assertNotIn(b"fixture-session", blob)
        with self.assertRaises(SocialError):
            self.vault.open("x", "qq-900-200", blob)

    async def test_missing_model_keeps_due_job_and_changed_owner_cannot_see_state(self):
        await self.start_service(verified=False)
        self.browser.authorized = True
        await self.command("login")
        await self.subscribe()
        await self.worker.social_runtime.tick()
        self.assertEqual((await self.command("status"))["nextAt"], 1000)
        self.assertEqual(self.bot.sends, 0)
        await self.start_service()
        await self.worker.social_runtime.tick()
        self.assertEqual(self.bot.sends, 1)
        await self.start_service(main="200")
        with self.assertRaises(Failure) as changed:
            await self.command("status")
        self.assertEqual(changed.exception.code, "session_changed")
        self.assertFalse((await self.command("status", expectedMainQq="200"))["loggedIn"])
        self.assertEqual(len(list(self.directory.glob("social-*.sqlite"))), 1)
        self.worker.disconnect()
        self.assertIsNone(self.worker.social_runtime.settings)

    async def test_lost_qq_receipt_is_checked_after_restart_without_sending_again(self):
        await self.start_service()
        self.browser.authorized = True
        await self.command("login")
        await self.subscribe()
        self.bot.drop = True
        await self.worker.social_runtime.tick()
        status = await self.command("status")
        self.assertEqual(status["reconciling"], 1)
        self.assertEqual(self.bot.sends, 1)
        await self.close_worker()
        self.open_worker()
        await self.start_service()
        self.clock += 61
        await self.worker.social_runtime.tick()
        status = await self.command("status")
        self.assertEqual(status["recentItems"][0]["deliveryState"], "delivered")
        self.assertEqual(status["reconciling"], 0)
        self.assertEqual(self.bot.sends, 1)
        self.assertEqual(len(self.model_inputs), 2)

    async def test_status_and_pause_during_blocked_summary_then_resume_once(self):
        await self.start_service()
        self.browser.authorized = True
        await self.command("login")
        await self.subscribe()
        started, release = asyncio.Event(), asyncio.Event()
        async def hold_summary(messages, document):
            if "candidates" not in document:
                started.set()
                await release.wait()
        self.model_hook = hold_summary
        task = asyncio.create_task(self.worker.social_runtime.tick())
        try:
            await asyncio.wait_for(started.wait(), 2)
            # This older request is queued behind the running tick.
            older = asyncio.create_task(self.subscribe())
            await asyncio.sleep(0)
            status = await asyncio.wait_for(self.command("status"), 1)
            self.assertEqual(status["jobState"], "running")
            paused = await asyncio.wait_for(self.command("pause"), 1)
            self.assertFalse(paused["enabled"])
            self.assertEqual(paused["jobState"], "running")
            self.assertTrue(paused["loggedIn"])
        finally:
            release.set()
            await task
        with self.assertRaises(Failure) as superseded:
            await older
        self.assertEqual(superseded.exception.code, "platform_paused")
        self.assertEqual(self.bot.sends, 0)
        await self.close_worker()
        self.open_worker()
        await self.start_service()
        self.assertFalse((await self.command("status"))["enabled"])
        await self.worker.social_runtime.tick()
        self.assertEqual(self.bot.sends, 0)
        await self.subscribe()
        await self.worker.social_runtime.tick()
        await self.worker.social_runtime.tick()
        self.assertEqual((await self.command("status"))["recentItems"][0]["deliveryState"], "delivered")
        self.assertEqual(self.bot.sends, 1)
        self.assertEqual(len(self.model_inputs), 2)

    async def test_pause_during_public_draft_keeps_original_job_without_dispatch(self):
        self.browser.authorized = True
        self.browser.snapshot_value = {"items": [{"bvid": "BV1", "title": "手工视频"}]}
        self.browser.material_value = {"subtitles": [{"start": 1, "text": "打磨边缘"}]}
        self.public_text = "可以看到打磨边缘的过程。"
        await self.start_service()
        async def command(op, **data):
            return await self.command(op, platform="bilibili", **data)
        settings = dict(interest="手工", intervalSeconds=60, dailyQuota=4, autoAction="comment")
        await command("login")
        await command("subscribe", **settings)
        await self.worker.social_runtime.tick()
        started, release = asyncio.Event(), asyncio.Event()
        async def hold_public(messages, document):
            if "公开交流" in messages[0]["content"]:
                started.set()
                await release.wait()
        self.model_hook = hold_public
        task = asyncio.create_task(self.worker.social_runtime.tick())
        try:
            await asyncio.wait_for(started.wait(), 2)
            status = await asyncio.wait_for(command("status"), 1)
            job, = status["actions"]
            self.assertEqual(job["state"], "running")
            self.assertFalse((await asyncio.wait_for(command("pause"), 1))["enabled"])
        finally:
            release.set()
            await task
        self.assertEqual(self.browser.actions, [])
        self.assertEqual((await command("status"))["actions"][0]["requestId"], job["requestId"])
        await command("subscribe", **settings)
        for _ in range(3):
            await self.worker.social_runtime.tick()
        self.assertEqual(len(self.browser.actions), 1)
        action, = (await command("status"))["actions"]
        self.assertEqual((action["requestId"], action["state"]), (job["requestId"], "done"))
        self.assertEqual(self.bot.sends, 1)

    async def test_pause_while_qq_identity_is_in_flight_blocks_last_dispatch_guard(self):
        await self.start_service()
        self.browser.authorized = True
        await self.command("login")
        await self.subscribe()
        call = self.bot.call
        started, release = asyncio.Event(), asyncio.Event()
        async def hold_identity(method, args=None):
            if method == "get_login_info":
                started.set()
                await release.wait()
            return await call(method, args)
        self.bot.call = hold_identity
        task = asyncio.create_task(self.worker.social_runtime.tick())
        try:
            await asyncio.wait_for(started.wait(), 2)
            self.assertFalse((await asyncio.wait_for(self.command("pause"), 1))["enabled"])
        finally:
            release.set()
            await task
        self.assertEqual(self.bot.sends, 0)
        self.assertEqual(self.history.db.execute("SELECT count(*) FROM social_qq_receipts").fetchone()[0], 0)
        self.clock += 3600
        await self.subscribe()
        await self.worker.social_runtime.tick()
        await self.worker.social_runtime.tick()
        self.assertEqual(self.bot.sends, 1)

    async def test_pause_rechecks_binding_after_sqlite_writer_releases_lock(self):
        self.browser.authorized = True
        await self.start_service()
        await self.command("login")
        await self.subscribe()
        service = self.worker.social_runtime
        original = service._control
        started = asyncio.Event()
        def enter_control(*args):
            service.loop.call_soon_threadsafe(started.set)
            return original(*args)
        db = sqlite3.connect(next(self.directory.glob("social-*.sqlite")))
        try:
            db.execute("BEGIN IMMEDIATE")
            with patch.object(service, "_control", enter_control):
                request = asyncio.create_task(self.command("pause"))
                try:
                    await asyncio.wait_for(started.wait(), 2)
                    await self.start_service(main="200")
                finally:
                    db.rollback()
                with self.assertRaises(Failure) as rejected:
                    await asyncio.wait_for(request, 2)
                self.assertEqual(rejected.exception.code, "session_changed")
            self.assertEqual(db.execute("SELECT enabled FROM subscription").fetchone(), (1,))
            await self.start_service()
            await service.tick()
            self.assertEqual(self.bot.sends, 1)
        finally:
            db.close()

    async def check_revoked_action_after_exhausted_pause(self, *, decision=None, **changed):
        self.browser.authorized = True
        self.browser.snapshot_value = {"items": [{"bvid": "BV1", "title": "工艺"}]}
        self.browser.material_value = {"subtitles": [{"start": 1, "text": "打磨"}]}
        self.public_text = "画面展示打磨工艺。"
        await self.start_service()
        async def command(op, **data):
            return await self.command(op, platform="bilibili", **data)
        settings = dict(autoAction="mention", mainUid="56789", intervalSeconds=60, dailyQuota=6)
        await command("login")
        await command("subscribe", **settings)
        await self.worker.social_runtime.tick()
        job, = (await command("status"))["actions"]
        checking = "b" * 32
        db = sqlite3.connect(next(self.directory.glob("social-*.sqlite")))
        try:
            with db:
                # Persist the state of the last pre-dispatch failure, and another
                # request for the same item whose earlier submit needs a receipt.
                db.execute("""UPDATE social_jobs SET status='failed',last_error='platform_paused',
                              attempts=?,next_at=? WHERE id=?""", (MAX_RETRIES, self.clock, job["requestId"]))
                db.execute("""INSERT INTO social_jobs(id,platform,account_id,kind,payload,status,attempts,next_at,last_error)
                              SELECT ?,platform,account_id,kind,json_set(payload,'$.reconcileOnly',json('true'),
                                     '$.text',?,'$.executionId',?),'queued',?,?, 'publication_uncertain'
                              FROM social_jobs WHERE id=?""",
                           (checking, self.public_text, "exec:" + checking, MAX_RETRIES, self.clock, job["requestId"]))
        finally:
            db.close()
        await command("pause")
        if decision:
            state = await command("feedback", itemId="BV1", decision=decision)
            self.assertEqual({a["requestId"]: a["state"] for a in state["actions"]}[job["requestId"]], "cancelled")
        await self.close_worker()
        self.open_worker()
        await self.start_service()
        state = await command("subscribe", **{**settings, **changed})
        self.assertEqual({a["requestId"]: a["state"] for a in state["actions"]},
                         {job["requestId"]: "cancelled", checking: "queued"})
        attempts = []
        def publish(platform, profile, session, name, payload):
            attempts.append(payload)
            return {"ok": True, "platformId": "1234"}
        self.browser.action = publish
        for _ in range(3):
            await self.worker.social_runtime.tick()
        self.assertEqual([(p["requestId"], p.get("reconcileOnly"), p["item"]["targetUid"]) for p in attempts],
                         [(f"job:{checking}:exec:{checking}", True, "56789")])
        states = {a["requestId"]: a for a in (await command("status"))["actions"]}
        self.assertEqual(states[job["requestId"]]["state"], "cancelled")
        self.assertEqual((states[checking]["state"], states[checking]["platformId"]), ("done", "1234"))

    async def test_downgrade_to_read_only_cancels_exhausted_automatic_action(self):
        await self.check_revoked_action_after_exhausted_pause(autoAction="none")

    async def test_changed_main_uid_cancels_exhausted_automatic_mention(self):
        await self.check_revoked_action_after_exhausted_pause(mainUid="34567")

    async def test_rejected_item_cancels_exhausted_automatic_action(self):
        await self.check_revoked_action_after_exhausted_pause(decision="rejected")

    async def test_deferred_item_cancels_exhausted_automatic_action(self):
        await self.check_revoked_action_after_exhausted_pause(decision="deferred")

    async def restore_failed_public_job(self, code, *, new_settings=None, reject=False, keep_paused=False):
        self.browser.login = lambda p,a: {"phase":"authorized", "identity":"fixture-bili", "sessionId":"fixture-session"}
        self.browser.snapshot_value = {"items":[{"bvid":"BV1","title":"手工"}]}
        self.browser.material_value = {"subtitles":[{"start":0,"text":"打磨"}]}
        await self.start_service()
        async def command(op, **args):
            return await self.command(op, platform="bilibili", **args)
        params = dict(autoAction="mention", mainUid="123", intervalSeconds=60, dailyQuota=3)
        await command("login")
        await command("subscribe", **params)
        await self.worker.social_runtime.tick()
        await command("pause")
        db = sqlite3.connect(next(self.directory.glob("social-*.sqlite")))
        try:
            with db:
                db.execute("""UPDATE social_jobs SET status='failed',attempts=?,last_error=?,
                           payload=json_set(payload,'$.text','草稿') WHERE kind='auto_action'""", (MAX_RETRIES, code))
            job, execution = db.execute("SELECT id,json_extract(payload,'$.executionId') FROM social_jobs WHERE kind='auto_action'").fetchone()
            if reject:
                await command("feedback", itemId="BV1", decision="rejected")
            await self.close_worker()
            self.open_worker()
            await self.start_service()
            captured = []
            def publish(platform, account, session, name, data):
                captured.append(data)
                return {"ok":True, "platformId":"345"}
            self.browser.action = publish
            if not keep_paused:
                await command("subscribe", **{**params, **(new_settings or {})})
            for _ in range(3):
                await self.worker.social_runtime.tick()
            return job, execution, captured, (await command("status"))["actions"][0]
        finally:
            db.close()

    async def test_legacy_mixed_failure_can_only_query_original_publication(self):
        job, execution, calls, state = await self.restore_failed_public_job("browser_unavailable")
        self.assertEqual([(r["requestId"], r["reconcileOnly"]) for r in calls], [(f"job:{job}:{execution}", True)])
        self.assertEqual((state["state"], state["platformId"]), ("done", "345"))

    async def test_legacy_predispatch_failure_replays_same_authorized_draft(self):
        job, execution, calls, state = await self.restore_failed_public_job("browser_login_busy")
        self.assertEqual(len(calls), 1)
        self.assertEqual((calls[0]["requestId"], calls[0]["item"]["text"], calls[0]["item"]["targetUid"]),
                         (f"job:{job}:{execution}", "草稿", "123"))
        self.assertFalse(calls[0].get("reconcileOnly"))
        self.assertEqual(state["state"], "done")

    async def test_legacy_publication_with_new_uid_stays_cancelled(self):
        _, _, calls, state = await self.restore_failed_public_job("browser_login_busy", new_settings={"mainUid":"321"})
        self.assertEqual((calls, state["state"]), ([], "cancelled"))

    async def test_legacy_publication_with_disabled_mode_stays_cancelled(self):
        _, _, calls, state = await self.restore_failed_public_job("browser_login_busy", new_settings={"autoAction":"none"})
        self.assertEqual((calls, state["state"]), ([], "cancelled"))

    async def test_legacy_publication_with_rejected_item_stays_cancelled(self):
        _, _, calls, state = await self.restore_failed_public_job("browser_unavailable", reject=True)
        self.assertEqual((calls, state["state"]), ([], "cancelled"))

    async def test_legacy_publication_cannot_resume_paused_subscription(self):
        _, _, calls, state = await self.restore_failed_public_job("browser_login_busy", keep_paused=True)
        self.assertEqual((calls, state["state"]), ([], "failed"))

    async def test_legacy_publication_rejected_by_platform_remains_failed(self):
        _, _, calls, state = await self.restore_failed_public_job("publication_rejected")
        self.assertEqual((calls, state["state"]), ([], "failed"))

    async def test_qq_pre_dispatch_outage_can_recover_after_extended_downtime(self):
        self.browser.authorized = True
        await self.start_service()
        await self.command("login")
        await self.subscribe()
        def offline_identity():
            raise TimeoutError("fixture disconnected before reservation")
        self.bot.before_identity = offline_identity
        for _ in range(12):
            await self.worker.social_runtime.tick()
            self.assertEqual((await self.command("status"))["queued"], 1)
            self.clock += 3601
        self.assertEqual(self.bot.sends, 0)
        self.bot.before_identity = None
        await self.worker.social_runtime.tick()
        self.assertEqual(self.bot.sends, 1)
        self.assertEqual((await self.command("status"))["recentItems"][0]["deliveryState"], "delivered")

    async def test_bili_summary_actions_and_feedback_under_same_owner(self):
        await self.start_service()
        self.browser.authorized = True
        self.browser.snapshot_value = {"items": [{"bvid": "BV1", "title": "手工打磨"}]}
        self.browser.material_value = {"subtitles": [{"start": 3, "end": 4, "text": "砂纸打磨"}]}
        async def command(op, **kwargs):
            return await self.command(op, platform="bilibili", **kwargs)
        await command("login")
        await command("subscribe", interest="制造", intervalSeconds=60, dailyQuota=3, mainUid="123456")
        await self.worker.social_runtime.tick()
        self.assertEqual(self.model_inputs[-1]["evidence"]["subtitles"][0]["text"], "砂纸打磨")
        args = dict(itemId="BV1", text="看这段", action="mention", requestId="a"*32)
        await command("action", **args)
        self.clock += 1
        await self.worker.social_runtime.tick()
        status = await command("action", **args)
        self.assertEqual(status["actions"][0]["state"], "done")
        self.assertEqual(len(self.browser.actions), 1)
        with self.assertRaises(Failure):
            await command("action", **{**args, "text": "替换正文"})
        status = await command("feedback", itemId="BV1", decision="rejected", reason="已看过")
        self.assertEqual(status["recentItems"][0]["feedback"], "rejected")
        self.assertEqual(self.bot.sends, 1)

    async def test_opted_in_public_action_survives_lost_receipt_with_frozen_public_draft(self):
        self.browser.authorized = True
        self.browser.snapshot_value = {"items": [{"bvid": "BV1", "title": "打磨"}]}
        self.browser.material_value = {"subtitles": [{"start": 0, "end": 2, "text": "打磨边缘"}]}
        await self.start_service()
        await self.command("login", platform="bilibili")
        async def setup(mode="mention"):
            return await self.command("subscribe", platform="bilibili", interest="私下的兴趣标签", intervalSeconds=60,
                                      dailyQuota=3, mainUid="56789", autoAction=mode)
        await setup()
        attempts = []
        real_writes = []
        def publish(platform, account, session_id, name, payload):
            attempts.append(payload)
            if payload.get("reconcileOnly"):
                return {"ok": True, "platformId": "1234"}
            real_writes.append(payload)
            raise SocialError("publication_uncertain", "fixture")
        self.browser.action = publish
        self.public_text = "片头演示了打磨边缘。"
        await self.worker.social_runtime.tick()
        await self.worker.social_runtime.tick()
        self.assertEqual(len(self.model_inputs), 3)
        public_prompt = str(self.model_inputs[-1])
        for private_value in ("私下的兴趣标签", "56789", "夹具摘要"):
            self.assertNotIn(private_value, public_prompt)
        self.assertEqual(real_writes[0]["item"]["text"], self.public_text)
        self.assertEqual(real_writes[0]["item"]["targetUid"], "56789")
        await self.close_worker()
        self.open_worker()
        await self.start_service()
        await setup("none")
        self.clock += 61
        await self.worker.social_runtime.tick()
        await self.worker.social_runtime.tick()
        action, = (await self.command("status", platform="bilibili"))["actions"]
        self.assertEqual((action["state"], action["platformId"]), ("done", "1234"))
        self.assertEqual(attempts[0]["requestId"], attempts[1]["requestId"])
        self.assertEqual(len(real_writes), 1)
        self.assertEqual(len(self.model_inputs), 3)

    async def test_automatic_publication_requires_current_permission_and_substantive_draft(self):
        self.browser.authorized = True
        self.browser.snapshot_value = {"items": [{"bvid": "BV1", "title": "打磨"}]}
        self.browser.material_value = {"frames": [{"at": 1, "description": "手工打磨"}]}
        await self.start_service()
        await self.command("login", platform="bilibili")
        async def settings(mode):
            return await self.command("subscribe", platform="bilibili", interest="手工", intervalSeconds=60,
                                      dailyQuota=4, autoAction=mode)
        with self.assertRaises(Failure):
            await settings("mention")
        await settings("share")
        await self.worker.social_runtime.tick()
        await settings("none")
        await self.worker.social_runtime.tick()
        self.assertEqual((await self.command("status", platform="bilibili"))["actions"][0]["state"], "cancelled")
        await settings("comment")
        self.browser.snapshot_value["items"][0]["bvid"] = "BV2"
        await self.worker.social_runtime.tick()
        await self.worker.social_runtime.tick()
        status = await self.command("status", platform="bilibili")
        self.assertEqual([a["state"] for a in status["actions"]], ["cancelled", "cancelled"])
        self.assertEqual(self.browser.actions, [])

    async def test_periodic_observation_survives_prolonged_browser_outage(self):
        await self.start_service()
        self.browser.authorized = True
        await self.command("login")
        await self.subscribe()
        read = self.browser.snapshot
        def unavailable(*args):
            raise OSError("fixture shutdown")
        self.browser.snapshot = unavailable
        for _ in range(12):
            await self.worker.social_runtime.tick()
            status = await self.command("status")
            self.assertEqual(status["jobState"], "queued")
            self.assertGreater(status["nextAt"], self.clock)
            self.clock = status["nextAt"]
        self.browser.snapshot = read
        await self.worker.social_runtime.tick()
        self.assertEqual(self.bot.sends, 1)
        self.assertEqual((await self.command("status"))["lastError"], "")

    async def test_watch_window_reuses_saved_local_chat_quiet_hours(self):
        def timestamp(hour):
            return int(time.mktime((2026, 10, 10, hour, 15, 0, 0, 0, -1)))
        self.clock = timestamp(4)
        await self.start_service()
        self.worker.social_runtime.settings["rules"].update(quietHours=True, quietStart="23:00", quietEnd="07:00")
        self.browser.authorized = True
        await self.command("login")
        await self.subscribe()
        await self.worker.social_runtime.tick()
        self.assertEqual(self.model_inputs, [])
        self.assertEqual(self.bot.sends, 0)
        self.clock = timestamp(7)
        await self.worker.social_runtime.tick()
        self.assertEqual(self.bot.sends, 1)

    async def test_new_feedback_reopens_only_unselected_candidates(self):
        await self.start_service()
        self.browser.authorized = True
        self.browser.snapshot_value["items"].append({"id": "43", "text": "第二条", "author": "maker"})
        await self.command("login")
        await self.subscribe()
        await self.worker.social_runtime.tick()
        self.assertEqual(self.bot.sends, 1)
        self.clock += 61
        await self.worker.social_runtime.tick()
        self.assertEqual(len(self.model_inputs), 2)
        await self.command("feedback", itemId="42", decision="accepted", reason="想看制作步骤")
        self.clock += 61
        await self.worker.social_runtime.tick()
        prompt = self.model_inputs[-2]
        self.assertEqual([c["id"] for c in prompt["candidates"]], ["43"])
        self.assertEqual(prompt["recentFeedback"][0]["reason"], "想看制作步骤")
        self.assertEqual(self.bot.sends, 2)

    async def test_confirmed_platform_logout_persists_and_suspends_reading(self):
        await self.start_service()
        self.browser.authorized = True
        await self.command("login")
        await self.subscribe()
        def expired(*args):
            raise SocialError("login_required", "fixture logout")
        self.browser.snapshot = expired
        self.browser.refresh = expired
        await self.worker.social_runtime.tick()
        self.assertFalse((await self.command("status"))["loggedIn"])
        self.assertEqual((await self.command("status"))["lastError"], "login_required")
        self.clock += 120
        await self.worker.social_runtime.tick()
        self.assertEqual(len(self.model_inputs), 0)
        result = await self.command("login")
        self.assertTrue(result["loggedIn"])
