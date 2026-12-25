"""Offline end-to-end check of the worker's private protocol against local QQ and model fixtures."""
import asyncio
import base64
import datetime
import hashlib
import importlib.util
import json
import os
import sqlite3
import struct
import subprocess
import tempfile
import time
import unittest
import urllib.error
from unittest import mock
from pathlib import Path


source = Path(__file__).resolve().parents[1] / "platform/openwrt/package/elysiumd/files/worker.py"
spec = importlib.util.spec_from_file_location("native_chat", source)
chat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chat)


async def until(predicate):
    async def wait():
        while not predicate():
            await asyncio.sleep(0.01)
    await asyncio.wait_for(wait(), 3)


async def listen(handler):
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def headers(reader):
    raw = await reader.readuntil(b"\r\n\r\n")
    lines = raw.decode("ascii").strip().split("\r\n")
    return lines[0].split()[1], dict(line.split(": ", 1) for line in lines[1:])


class NativeChat(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.servers, self.jobs = [], []
        self.account, self.qr = 101101, "test-qq-opaque-content"
        self.web_status = {"qrcodeurl": self.qr, "isLogin": False, "loginPhase": "waiting_qrcode"}
        self.model_calls, self.qq_sends, self.routes = [], [], []
        self.credential = "local-session"
        self.credential_expired = False
        self.expected_model = "fixture"
        self.originals = {}
        self.private_history = []
        self.native_online = True
        self.model_gate = asyncio.Event()
        self.model_gate.set()
        self.writer = None
        self.model_fail = False
        self.model_response = None
        self.delay_replacement = False
        self.refresh_delay = 0
        self.refresh_error = None
        self.drop_receipt = False
        self.store = chat.History(os.path.join(self.temp.name, "history.sqlite"))
        webserver, port = await listen(self.http)
        self.servers.append(webserver)
        self.model_url = "http://127.0.0.1:%d/v1" % port
        web = chat.Login("local-web-token", "http://127.0.0.1:%d/api/" % port)
        qqserver, port = await listen(self.websocket)
        self.servers.append(qqserver)
        self.bot = chat.OneBot("local-qq-token", port)
        self.worker = chat.Worker(self.store, self.bot, web)
        self.jobs.append(asyncio.create_task(self.worker.replies()))
        handler = lambda r, w: chat.control(self.worker, r, w)
        if hasattr(asyncio, "start_unix_server"):
            self.sock = os.path.join(self.temp.name, "control.sock")
            server = await asyncio.start_unix_server(handler, self.sock, limit=6 * 1024 * 1024)
            self.connect = lambda: asyncio.open_unix_connection(self.sock)
        else:
            server, port = await listen(handler)
            self.connect = lambda: asyncio.open_connection("127.0.0.1", port)
        self.servers.append(server)
        self.contacts = dict(accountId=str(self.account), groups="303303", friends="202202")
        self.config = dict(model=dict(baseUrl=self.model_url, model="fixture", apiKey="model-token"),
                           persona=dict(name="角色甲", summary="用户保存的设定", voice="用户保存的语气", boundaries="用户保存的边界"),
                           rules=dict(trigger="mention", wakeWords="", privateReplies=True, groupReplies=True,
                                      instructions="用户保存的回复规则", quietHours=False, memory=True, dailyLimit=0),
                           contacts=self.contacts)

    async def asyncTearDown(self):
        self.model_gate.set()
        if self.worker.web.operation is not None:
            self.jobs.append(self.worker.web.operation)
        for job in self.jobs:
            job.cancel()
        await asyncio.gather(*self.jobs, return_exceptions=True)
        if self.writer:
            self.writer.close()
        for server in self.servers:
            server.close()
            await server.wait_closed()
        self.store.db.close()
        self.temp.cleanup()

    async def http(self, reader, writer):
        path, fields = await headers(reader)
        body = json.loads(await reader.readexactly(int(fields["Content-Length"])))
        self.routes.append(path)
        status = 200
        if path == "/api/auth/login":
            self.assertEqual(body["hash"], hashlib.sha256(b"local-web-token.napcat").hexdigest())
            if self.credential_expired:
                self.credential = "new-local-session"
                self.credential_expired = False
            reply = {"code": 0, "data": {"Credential": self.credential}}
        elif path.startswith("/api/QQLogin/"):
            self.assertIn(path, ("/api/QQLogin/CheckLoginStatus", "/api/QQLogin/RefreshQRcode"))
            self.assertEqual(fields["Authorization"], "Bearer " + self.credential)
            reply = {"code": 0, "data": self.web_status}
            if self.credential_expired:
                status, reply = 401, {"code": -1, "message": "Unauthorized"}
            elif path.endswith("RefreshQRcode"):
                self.last_qr_request = body
                if self.refresh_delay:
                    await asyncio.sleep(self.refresh_delay)
                if self.delay_replacement:
                    self.web_status["loginError"] = ""
                else:
                    self.web_status = {"isLogin": False, "qrcodeurl": "test-replacement-qr"}
                reply["data"] = {"qrcodeurl": self.web_status.get("qrcodeurl")}
                if self.refresh_error is not None:
                    reply = {"code": -1, "message": self.refresh_error}
        else:
            self.assertEqual(path, "/v1/chat/completions")
            self.assertEqual(fields["Authorization"], "Bearer model-token")
            self.assertEqual(body["model"], self.expected_model)
            self.model_calls.append(body)
            await self.model_gate.wait()
            reply = {} if self.model_fail else {"choices": [{"message": {"content": "测试模型回复"}}],
                                                "usage": {"total_tokens": 17}}
            if self.model_response is not None:
                status, reply = self.model_response
        raw = reply if isinstance(reply, bytes) else chat.encode(reply)
        writer.write(("HTTP/1.1 %d Result\r\n" % status).encode() +
                     b"Connection: close\r\nContent-Type: application/json\r\nContent-Length: "
                     + str(len(raw)).encode() + b"\r\n\r\n" + raw)
        await writer.drain()
        writer.close()

    def push(self, value):
        raw = chat.encode(value)
        size = bytes([len(raw)]) if len(raw) < 126 else struct.pack("!BH", 126, len(raw))
        self.writer.write(b"\x81" + size + raw)

    async def websocket(self, reader, writer):
        _, fields = await headers(reader)
        self.assertEqual(fields["Authorization"], "Bearer local-qq-token")
        key = fields["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        accept = base64.b64encode(hashlib.sha1(key.encode()).digest())
        writer.write(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                     + b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        self.writer = writer
        try:
            while True:
                head = await reader.readexactly(2)
                self.assertEqual(head[0], 129)
                self.assertTrue(head[1] & 128)
                size = head[1] & 127
                if size >= 126:
                    size = int.from_bytes(await reader.readexactly(2 if size == 126 else 8), "big")
                mask = await reader.readexactly(4)
                payload = await reader.readexactly(size)
                call = json.loads(bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload)))
                action, params = call["action"], call["params"]
                if action == "get_login_info":
                    result = {"user_id": self.account, "nickname": "测试账号"}
                elif action == "get_status":
                    result = {"online": self.native_online, "good": self.native_online}
                elif action == "get_friend_list":
                    result = [{"user_id": 202202, "nickname": "好友", "remark": "测试好友"}]
                elif action == "get_msg":
                    result = self.originals.get(str(params["message_id"]))
                elif action == "get_friend_msg_history":
                    self.assertEqual(params["user_id"], "202202")
                    result = {"messages": self.private_history}
                elif action == "get_group_list":
                    result = [{"group_id": 303303, "group_name": "测试群"}]
                else:
                    self.assertIn(action, ["send_group_msg", "send_private_msg"])
                    self.assertIsInstance(params["user_id" if action == "send_private_msg" else "group_id"], str)
                    self.qq_sends.append((action, params))
                    if self.drop_receipt:
                        return
                    result = {"message_id": 200 + len(self.qq_sends)}
                self.push(dict(status="ok", retcode=0, data=result, echo=call["echo"]))
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()

    async def request(self, action, data=None, expect=200):
        reader, writer = await self.connect()
        writer.write(chat.encode(dict(action=action, data=data or {})) + b"\n")
        reply = json.loads(await asyncio.wait_for(reader.readline(), 3))
        writer.close()
        self.assertEqual(reply["status"], expect, reply)
        return reply["body"]

    async def online(self):
        self.jobs.append(asyncio.create_task(self.bot.serve(self.worker.sync, self.worker.live_event, self.worker.disconnect)))
        await until(lambda: len(self.worker.directory) == 2)
        await self.request("permissions", {"contacts": self.contacts})

    async def test_missing_native_push_reconciles_without_panel_or_duplicate_reply(self):
        await self.online()
        await self.request("enable", {"config": self.config})
        now = int(time.time())
        self.store.add(str(self.account), "private", "202202", "anchor", "incoming", "先前的消息", "好友", now-7200)
        def msg(ident, sender, when):
            return dict(message_type="private", message_id=ident, user_id=sender, time=when,
                        sender={"user_id": sender}, message=[{"type":"text", "data":{"text":"消息 " + str(ident)}}])
        self.private_history = [msg(830, 202202, now), msg(820, 202202, now-3600),
                                msg(827, self.account, now-10), msg(829, 404404, now),
                                dict(msg(831, 202202, now), self_id=404404)]
        self.jobs.append(asyncio.create_task(self.worker.watch_inbox()))
        await until(lambda: len(self.qq_sends) == 1)
        self.message(830, "private")
        await self.worker.reconcile_private("202202")
        visible = self.store.messages(str(self.account), {("private", "202202")})
        self.assertEqual([m["id"] for m in visible if m["id"] in ("820", "827", "830")], ["820", "827", "830"])
        self.assertEqual([m["direction"] for m in visible if m["id"] == "827"], ["outgoing"])
        self.assertFalse(any(m["id"] in ("829", "831") for m in visible))
        self.assertEqual(len(self.qq_sends), 1)

    async def test_cleared_private_history_stays_cleared_after_restart(self):
        await self.online()
        self.message(812, "private")
        await until(lambda: self.store.db.execute("SELECT 1 FROM messages WHERE id='812'").fetchone())
        await self.request("social", {"op":"clear", "scope":"session", "kind":"private", "targetId":"202202",
                                      "accountId":str(self.account), "confirmAccount":str(self.account)})
        self.private_history = [dict(message_type="private", message_id=812, user_id=202202, time=int(time.time())-3,
                                     message=[{"type":"text", "data":{"text":"已清除"}}])]
        reopened = chat.History(os.path.join(self.temp.name, "history.sqlite"))
        try:
            worker = chat.Worker(reopened, self.bot, self.worker.web)
            await worker.sync()
            worker.permissions(self.contacts)
            await worker.reconcile_private("202202")
            self.assertFalse(reopened.messages(str(self.account), {("private", "202202")}))
        finally:
            reopened.db.close()

    async def test_legacy_inbox_trigger_migrates_without_newer_sqlite_functions(self):
        db = self.store.db
        db.executescript("""
            DROP TRIGGER private_inbox_cleared;
            CREATE TRIGGER private_inbox_cleared AFTER DELETE ON messages BEGIN
                INSERT INTO private_inbox_floor VALUES(OLD.account,OLD.target,unixepoch()+1);
            END;
        """)
        def older_sqlite(action, _source, function, _database, _trigger):
            if action == sqlite3.SQLITE_FUNCTION and function == "unixepoch":
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        db.set_authorizer(older_sqlite)
        with self.assertRaises(sqlite3.OperationalError):
            db.execute("DELETE FROM messages WHERE id='fixture-missing'")
        db.rollback()

        reopened = chat.History(os.path.join(self.temp.name, "history.sqlite"))
        try:
            reopened.db.set_authorizer(older_sqlite)
            account, target = str(self.account), "202202"
            self.assertTrue(reopened.add(account, "private", target, "846", "incoming",
                                         "Fixture", "Fixture friend", int(time.time()),
                                         segments=[{"type": "face", "id": "14"}]))
            worker = chat.Worker(reopened, self.bot, self.worker.web)
            worker.permissions(self.contacts)
            before = int(time.time())
            worker.permissions(dict(self.contacts, friends="404404"))
            now = int(time.time())
            floors = dict(reopened.db.execute(
                "SELECT target,since FROM private_inbox_floor WHERE account=?", (account,)))
            self.assertIn(floors[target], range(before + 1, now + 2))
            self.assertIn(floors["404404"], range(before, now + 1))
            reopened.db.execute("DELETE FROM messages WHERE id='846'")
            self.assertFalse(reopened.messages(account, {("private", target)}))
            self.assertGreaterEqual(reopened.db.execute(
                "SELECT since FROM private_inbox_floor WHERE account=? AND target=?", (account, target)).fetchone()[0],
                now + 1)
        finally:
            reopened.db.close()

    async def test_transient_status_and_stale_identity_recover_without_login_flap(self):
        await self.online()
        writer = self.bot.writer
        self.native_online = False
        await self.worker.sync()
        self.assertEqual(self.worker.account, str(self.account))
        healthy, probes = await self.worker.inbox_connection_health(writer, 0)
        self.assertFalse(healthy)
        self.assertEqual(probes, 1)
        self.assertTrue(self.worker.account)
        healthy, probes = await self.worker.inbox_connection_health(writer, probes)
        self.assertFalse(healthy)
        self.assertEqual(probes, 2)
        self.assertTrue(self.worker.account)
        healthy, probes = await self.worker.inbox_connection_health(writer, probes)
        self.assertFalse(healthy)
        self.assertEqual(probes, 0)
        self.assertFalse(self.worker.account)
        self.assertEqual((await self.request("reply-status"))["qq"]["phase"], "offline")
        self.native_online = True
        await until(lambda: self.worker.account == str(self.account))

    async def test_inbox_reconcile_error_keeps_login_and_automatic_replies(self):
        await self.online()
        await self.request("enable", {"config": self.config})
        connection = self.bot.writer
        with mock.patch.object(self.worker, "reconcile_private", side_effect=sqlite3.OperationalError("fixture")):
            task = asyncio.create_task(self.worker.watch_inbox())
            self.jobs.append(task)
            await until(lambda: task.done() or any(
                "OperationalError" in entry["message"] for entry in self.worker.logs))
            self.assertFalse(task.done(), "A private history error stopped the QQ inbox task")
            self.message(840, "private")
            await until(lambda: self.store.usage(str(self.account))["sent"] == 1)

        self.assertIs(self.bot.writer, connection)
        self.assertTrue(self.worker.reply_status()["enabled"])
        self.assertEqual(self.worker.reply_status()["qq"]["phase"], "online")
        self.assertEqual(len(self.qq_sends), 1)

    async def test_live_message_storage_error_keeps_qq_connected(self):
        await self.online()
        await self.request("enable", {"config": self.config})
        connection = self.bot.writer
        receive_task = self.jobs[-1]
        self.store.db.execute("""CREATE TEMP TRIGGER fail_one_message BEFORE INSERT ON messages
            WHEN NEW.id='842' BEGIN SELECT RAISE(ABORT, 'fixture'); END""")

        self.message(842, "private")
        await until(lambda: receive_task.done() or any(
            "QQ 实时收件处理失败" in entry["message"] for entry in self.worker.logs))
        self.assertFalse(receive_task.done(), "A storage error during a live QQ event stopped the connection task")
        self.assertEqual(self.store.usage(str(self.account))["received"], 0)

        self.message(843, "private")
        await until(lambda: self.store.usage(str(self.account))["sent"] == 1)
        self.assertIs(self.bot.writer, connection)
        self.assertEqual(self.worker.reply_status()["qq"]["phase"], "online")
        self.assertEqual(len(self.qq_sends), 1)

    async def test_one_failed_reply_does_not_stop_processing_new_messages(self):
        await self.online()
        self.config["rules"].update(memory=True, vision=True, readVideos=True,
                                    readWebPages=True, webSearch=True, splitReplies=True)
        await self.request("enable", {"config": self.config})
        connection = self.bot.writer
        reply_task = self.jobs[0]
        with mock.patch.object(self.worker, "turn_tools", side_effect=RuntimeError("fixture")):
            self.message(844, "private")
            await until(lambda: reply_task.done() or any(
                "自动回复处理失败" in entry["message"] for entry in self.worker.logs))
            self.assertFalse(reply_task.done(), "One automatic reply stopped the entire reply task")
            self.assertFalse(self.qq_sends)

        self.message(845, "private")
        await until(lambda: self.store.usage(str(self.account))["sent"] == 1)
        self.assertIs(self.bot.writer, connection)
        self.assertEqual(self.worker.reply_status()["qq"]["phase"], "online")
        self.assertEqual(len(self.qq_sends), 1)

    async def after_login_operation(self, action="refresh-qr", data=None):
        await self.request(action, data)
        task = self.worker.web.operation
        if task is not None:
            await asyncio.wait_for(asyncio.shield(task), 6)
        return await self.request("refresh")

    def message(self, ident, kind, mentioned=False, sender=202202):
        parts = [{"type": "text", "data": {"text": "收到的消息 " + str(ident)}}]
        if mentioned:
            parts.insert(0, {"type": "at", "data": {"qq": str(self.account)}})
        self.push(dict(post_type="message", self_id=self.account, user_id=sender, group_id=303303,
                       message_type=kind, message_id=ident, time=int(time.time()), message=parts,
                       sender={"nickname": "测试发件人"}))

    async def test_first_login_reads_the_qr_that_qq_has_already_provided(self):
        state = await self.request("login")
        self.assertEqual(state["login"]["qrUrl"], self.qr)
        self.assertEqual(self.routes, ["/api/auth/login", "/api/QQLogin/CheckLoginStatus"])
        self.web_status["loginPhase"] = "qrcode_scanned"
        self.assertEqual((await self.request("refresh"))["login"],
                         {"phase": "scanned", "message": "已扫码，请在手机 QQ 上确认。"})
        self.assertNotIn("/api/QQLogin/RefreshQRcode", self.routes)

    async def test_only_explicit_refresh_requests_a_code_after_native_failure(self):
        route = "/api/QQLogin/RefreshQRcode"
        self.web_status = dict(isLogin=False, loginPhase="offline", qrcodeurl="")
        for action in ("login", "refresh", "refresh", "state"):
            self.assertEqual((await self.request(action))["login"]["phase"], "preparing")
        self.assertNotIn(route, self.routes)
        self.web_status["loginError"] = "upstream detail with private account and token"
        blocked = (await self.request("refresh"))["login"]
        self.assertEqual(blocked["phase"], "error")
        self.assertNotIn(self.web_status["loginError"], blocked["message"])
        self.assertEqual((await self.after_login_operation())["login"]["qrUrl"], "test-replacement-qr")
        self.assertEqual(self.routes.count(route), 1)

    def native_idle(self, phase="offline"):
        return dict(isLogin=False, isOffline=False, coreReady=False, qrLoginAccepted=False,
                    loginPhase=phase, qrcodeurl="", loginError="")

    async def test_qq_restart_requires_two_matching_status_reads_and_no_active_identity(self):
        stalled = dict(self.native_idle("qr_failed"), loginError="QQ_NATIVE_QR_RESTART_REQUIRED")
        for last, connected, allowed, restart in (
            (stalled, False, "1", True),
            (dict(stalled, qrcodeurl="late-code"), False, "1", False),
            (dict(stalled, loginPhase="qrcode_scanned"), False, "1", False),
            (dict(stalled, isLogin=True), False, "1", False),
            (stalled, True, "1", False),
            (stalled, False, "0", False),
        ):
            with self.subTest(last=last, connected=connected, allowed=allowed):
                self.worker.bot.writer = object() if connected else None
                with mock.patch.dict(os.environ, ELYSIUM_CHAT_RESTART_ON_QR_STALL=allowed), \
                     mock.patch.object(self.worker.web, "status", side_effect=[stalled, last]), \
                     mock.patch.object(chat.asyncio, "sleep", side_effect=asyncio.CancelledError):
                    with self.assertRaises(chat.RestartQQ if restart else asyncio.CancelledError):
                        await self.worker.watch_login()

    async def test_host_login_waits_for_recovery_and_retries_after_native_deadline(self):
        self.web_status = self.native_idle("restoring")
        state = await self.request("refresh-qr")
        self.assertIn("恢复账号", state["login"]["message"])
        self.assertNotIn("/api/QQLogin/RefreshQRcode", self.routes)
        self.web_status = dict(self.native_idle("qr_failed"), loginError="QQ_NATIVE_QR_TIMEOUT")
        state = await self.request("refresh")
        self.assertEqual(state["login"]["phase"], "error")
        self.assertIn("已接受取码请求", state["login"]["message"])
        self.assertEqual((await self.after_login_operation())["login"]["qrUrl"], "test-replacement-qr")
        self.assertEqual(self.routes.count("/api/QQLogin/RefreshQRcode"), 1)

    async def test_only_explicit_scan_can_interrupt_an_unconfirmed_restore(self):
        self.web_status = dict(self.native_idle("restore_wait"), restoreDecision="restore_pending", qrcodeurl="early")
        state = await self.request("login")
        self.assertEqual(state["login"]["phase"], "recovering")
        self.assertNotIn("qrUrl", state["login"])
        self.assertNotIn("/api/QQLogin/RefreshQRcode", self.routes)
        state = await self.after_login_operation("refresh-qr")
        self.assertEqual(self.last_qr_request, {"previous": "", "manualScan": True})
        self.assertEqual(state["login"]["qrUrl"], "test-replacement-qr")
        self.web_status["restoreDecision"] = "verification_required"
        self.assertIn("重新验证", (await self.request("refresh"))["login"]["message"])
        self.web_status["restoreDecision"] = "session_expired"
        self.assertIn("上次登录授权已失效", (await self.request("refresh"))["login"]["message"])
        for decision, message in (("phone_confirmation_timeout", "验证结果"), ("scan_required", "重新登录")):
            self.web_status["restoreDecision"] = decision
            self.assertIn(message, (await self.request("refresh"))["login"]["message"])
        self.web_status = dict(self.native_idle("restore_wait"), restoreDecision="phone_confirmation")
        state = await self.request("refresh")
        self.assertEqual(state["login"]["phase"], "recovering")
        self.assertIn("如果没有确认提醒", state["login"]["message"])

    async def test_login_button_retries_the_waiting_connection_and_never_replaces_a_late_code(self):
        self.web_status = self.native_idle("connection_wait")
        self.assertEqual((await self.request("state"))["login"]["phase"], "error")
        await self.request("login")
        await self.worker.web.operation
        self.assertEqual((await self.request("login"))["login"]["qrUrl"], "test-replacement-qr")
        self.assertEqual(self.routes.count("/api/QQLogin/RefreshQRcode"), 1)

    async def test_bootstrap_is_observed_and_a_stalled_native_connection_can_be_retried(self):
        route = "/api/QQLogin/RefreshQRcode"
        self.web_status = self.native_idle("starting_login_service")
        self.assertIn("初始化", (await self.request("refresh"))["login"]["message"])
        self.worker.web.idle_since -= chat.Login.SHOW_RETRY_AFTER
        self.assertEqual((await self.request("login"))["login"]["phase"], "error")
        await self.request("refresh-qr")
        self.assertNotIn(route, self.routes)

        self.web_status = self.native_idle("connecting")
        self.assertIn("自动重连", (await self.request("refresh"))["login"]["message"])
        self.assertNotIn(route, self.routes)
        await self.request("login")
        await self.worker.web.operation
        self.assertEqual((await self.request("refresh"))["login"]["qrUrl"], "test-replacement-qr")
        self.assertIsNone(self.worker.web.idle_since)
        self.assertEqual(self.routes.count(route), 1)

    async def test_login_button_recovers_all_retryable_legacy_errors(self):
        route = "/api/QQLogin/RefreshQRcode"
        for attempt, kind in enumerate(("idle", "local_error", "native_error", "offline", "stale_generation"), start=1):
            with self.subTest(kind=kind):
                self.web_status = self.native_idle()
                self.worker.web = chat.Login("local-web-token", self.worker.web.endpoint)
                if kind == "idle":
                    self.worker.web.idle_since = time.monotonic() - chat.Login.SHOW_RETRY_AFTER
                elif kind == "local_error":
                    self.worker.web.refresh_error = "QQ 上次未回复。"
                elif kind == "native_error":
                    self.web_status["loginError"] = "upstream failure"
                elif kind == "stale_generation":
                    self.web_status["loginPhase"] = "generating_qrcode"
                    self.worker.web.refresh_error = "上次取码操作已结束。"
                else:
                    self.web_status["isOffline"] = True
                self.assertEqual((await self.request("refresh"))["login"]["phase"], "error")
                await self.request("login")
                await self.worker.web.operation
                self.assertEqual((await self.request("login"))["login"]["qrUrl"], "test-replacement-qr")
                self.assertEqual(self.routes.count(route), attempt)

    async def test_scan_start_waits_for_offline_and_requests_only_once(self):
        self.worker.web = chat.Login("local-web-token", self.worker.web.endpoint, scan_requested=True)
        self.web_status = self.native_idle("waiting_qrcode")
        route = "/api/QQLogin/RefreshQRcode"
        await self.request("login")
        self.assertNotIn(route, self.routes)
        self.assertTrue(self.worker.web.initial_request_available)
        self.web_status = self.native_idle()
        self.delay_replacement = True
        self.refresh_error = "QRCode Refresh Error: 二维码刷新超时：QQ 登录服务未返回新的二维码"
        self.assertEqual((await self.request("refresh"))["login"]["phase"], "preparing")
        await self.worker.web.operation
        for _ in range(3):
            state = await self.request("refresh")
            self.assertEqual(state["login"]["phase"], "error")
            self.assertIn("未返回新二维码", state["login"]["message"])
        self.assertEqual(self.routes.count(route), 1)
        self.web_status.update(loginPhase="waiting_qrcode", qrcodeurl="late-original-code")
        self.assertEqual((await self.request("refresh"))["login"]["qrUrl"], "late-original-code")
        self.assertEqual(self.routes.count(route), 1)

    async def test_existing_native_code_or_scan_consumes_initial_refresh_allowance(self):
        for phase, qr in (("waiting_qrcode", self.qr), ("qrcode_scanned", self.qr),
                          ("initializing", ""), ("ready", "")):
            self.worker.web = chat.Login("local-web-token", self.worker.web.endpoint, scan_requested=True)
            self.web_status = self.native_idle(phase)
            self.web_status["qrcodeurl"] = qr
            await self.request("login")
            self.assertFalse(self.worker.web.initial_request_available)
            self.web_status = self.native_idle()
            await self.request("refresh")
        self.assertNotIn("/api/QQLogin/RefreshQRcode", self.routes)

    async def test_boot_idle_exposes_manual_retry_without_disturbing_the_native_recovery(self):
        self.web_status = self.native_idle()
        self.assertEqual((await self.request("refresh"))["login"]["phase"], "preparing")
        self.worker.web.idle_since -= chat.Login.SHOW_RETRY_AFTER
        self.assertEqual((await self.request("refresh"))["login"]["phase"], "error")
        self.assertNotIn("/api/QQLogin/RefreshQRcode", self.routes)
        self.assertEqual((await self.after_login_operation())["login"]["qrUrl"], "test-replacement-qr")

    async def test_only_an_explicit_native_rejection_makes_generating_state_retryable(self):
        self.web_status = self.native_idle("generating_qrcode")
        route = "/api/QQLogin/RefreshQRcode"
        await self.request("refresh-qr")
        self.assertNotIn(route, self.routes)
        self.web_status = self.native_idle()
        self.delay_replacement = True
        self.refresh_error = chat.Login.REFRESH_REJECTED
        await self.after_login_operation()
        self.web_status["loginPhase"] = "generating_qrcode"
        self.assertEqual((await self.request("refresh"))["login"]["phase"], "error")
        self.assertEqual(self.routes.count(route), 1)
        self.refresh_error = None
        self.delay_replacement = False
        self.assertEqual((await self.after_login_operation())["login"]["qrUrl"], "test-replacement-qr")
        self.assertEqual(self.routes.count(route), 2)

    async def test_native_fast_login_is_observed_without_user_opening_the_panel(self):
        # Simulate the QQ process accepting the saved account. The worker must
        # wait for the separate OneBot identity and must never submit a login.
        self.web_status = dict(isLogin=True, loginPhase="initializing", qrcodeurl=self.qr)
        self.jobs.append(asyncio.create_task(self.worker.watch_login()))
        await until(lambda: self.worker.login is not None)
        self.assertIn("正在确认账号", self.worker.login["message"])
        self.assertNotIn("qrUrl", self.worker.login)
        self.assertFalse(self.worker.state()["online"])
        await self.online()
        state = self.worker.state()
        self.assertEqual(state["qq"]["accountId"], str(self.account))
        self.assertTrue(state["online"])
        self.assertEqual(self.store.last_account(), str(self.account))
        self.assertIsNone(state["login"])
        self.assertTrue(all(route in ("/api/auth/login", "/api/QQLogin/CheckLoginStatus") for route in self.routes))

    async def test_native_fallback_qr_wins_over_previous_login_error(self):
        self.web_status = dict(isLogin=False, qrcodeurl="", loginPhase="waiting_qrcode",
                               loginError="QQ 登录态已失效")
        self.assertEqual((await self.request("refresh"))["login"]["phase"], "error")
        self.web_status["qrcodeurl"] = "new-native-code"
        self.assertEqual((await self.request("refresh"))["login"]["qrUrl"], "new-native-code")
        self.assertNotIn("/api/QQLogin/RefreshQRcode", self.routes)

    async def test_new_qr_is_visible_while_refresh_response_is_still_pending(self):
        await self.request("login")
        self.refresh_delay = 0.3
        self.delay_replacement = True
        first = await self.request("refresh-qr")
        self.assertEqual(first["login"]["phase"], "preparing")
        await until(lambda: self.routes.count("/api/QQLogin/RefreshQRcode") == 1)
        self.web_status["qrcodeurl"] = "native-result"
        states = await asyncio.gather(*(self.request("refresh") for _ in range(4)))
        self.assertIn("native-result", [state["login"].get("qrUrl") for state in states])
        self.assertFalse(self.worker.web.operation.done())
        self.assertEqual(self.routes.count("/api/QQLogin/RefreshQRcode"), 1)
        await self.worker.web.operation

    async def test_read_only_panel_state_observes_code_after_a_cold_start(self):
        self.web_status = dict(isLogin=False, qrcodeurl="", loginPhase="waiting_qrcode")
        self.assertEqual((await self.request("state"))["login"]["phase"], "preparing")
        self.web_status["qrcodeurl"] = "first-native-qr-after-start"
        self.worker.last_login_check = time.monotonic() - 1
        self.assertEqual((await self.request("state"))["login"]["qrUrl"], "first-native-qr-after-start")
        self.assertNotIn("/api/QQLogin/RefreshQRcode", self.routes)

    async def test_initial_generation_and_reconnect_never_display_leftover_code(self):
        for phase in ("offline", "generating_qrcode", "reconnecting"):
            self.web_status = dict(isLogin=False, qrcodeurl=self.qr, loginPhase=phase)
            self.assertNotIn("qrUrl", (await self.request("refresh"))["login"])
        self.assertNotIn("/api/QQLogin/RefreshQRcode", self.routes)

    async def test_native_refresh_failure_is_not_replayed_and_late_qr_is_visible(self):
        route = "/api/QQLogin/RefreshQRcode"
        self.web_status = dict(isLogin=False, loginPhase="waiting_qrcode", qrcodeurl="")
        self.delay_replacement = True
        self.refresh_error = "QRCode Refresh Error: 二维码刷新超时：QQ 登录服务未返回新的二维码"
        failure = (await self.after_login_operation())["login"]
        self.assertEqual(failure["phase"], "error")
        self.assertIn("未返回新二维码", failure["message"])
        self.assertEqual((await self.request("refresh"))["login"], failure)
        self.web_status["qrcodeurl"] = "late-native-code"
        self.assertEqual((await self.request("refresh"))["login"]["qrUrl"], "late-native-code")
        self.assertEqual(self.routes.count(route), 1)

    async def test_explicit_retry_deduplicates_requests_while_native_refresh_is_running(self):
        await self.request("login")
        self.refresh_delay = 0.3
        route = "/api/QQLogin/RefreshQRcode"
        await asyncio.gather(*(self.request("refresh-qr") for _ in range(5)))
        await self.worker.web.operation
        self.assertEqual(self.routes.count(route), 1)
        self.assertEqual((await self.request("refresh"))["login"]["qrUrl"], "test-replacement-qr")

    async def test_worker_credentials_are_separate_and_checked_after_native_restarts(self):
        await self.request("login")
        self.credential_expired = True
        self.assertEqual((await self.request("refresh"))["login"]["qrUrl"], self.qr)
        self.assertEqual(self.worker.web.session, "new-local-session")
        self.assertEqual(self.routes.count("/api/auth/login"), 2)
        other = chat.Login("local-web-token", self.worker.web.endpoint)
        self.assertEqual(other.session, "")
        self.assertEqual((await other.read(lambda: True))["qrUrl"], self.qr)
        self.assertEqual(self.routes.count("/api/auth/login"), 3)

    async def test_onebot_connection_wins_over_concurrent_native_qr_refresh(self):
        await self.request("login")
        original = self.worker.web.status
        entered = asyncio.Event()
        release = asyncio.Event()

        async def pending():
            entered.set()
            await release.wait()
            return await original()

        self.worker.web.status = pending
        observing = asyncio.create_task(self.request("refresh-qr"))
        self.jobs.append(observing)
        await entered.wait()
        await self.online()
        release.set()
        state = await observing
        self.assertTrue(state["online"])
        self.assertIsNone(state["login"])
        self.assertNotIn("/api/QQLogin/RefreshQRcode", self.routes)

    async def test_media_reference_upload_reuse_and_account_revocation(self):
        await self.online()
        gif = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
        encoded = base64.b64encode(gif).decode()
        context = {"accountId": "101101", "kind": "private", "targetId": "202202"}
        url = "https://multimedia.nt.qq.com.cn/download?opaque=private-download-token"
        segments = [{"type": "text", "data": {"text": "收图"}},
                    {"type": "image", "data": {"url": url, "sub_type": 1, "summary": "表情包"}},
                    {"type": "face", "data": {"id": "14"}}]
        def get(url, limit):
            if url.startswith("https://wa.qq.com"):
                raise ValueError("face archive omitted in this test")
            self.assertEqual(url, "https://multimedia.nt.qq.com.cn/download?opaque=private-download-token")
            return gif
        with mock.patch.object(chat.media, "fetch", side_effect=get):
            self.push(dict(post_type="message", self_id=self.account, user_id=202202, message_type="private",
                           message_id=505, message=segments))
            await until(lambda: self.store.usage("101101")["received"] == 1 and not self.worker.prefetching)
            state = await self.request("state")
            stored = state["messages"][-1]["segments"]
            self.assertEqual([p["type"] for p in stored], ["text", "sticker", "face"])
            self.assertEqual(stored[2]["id"], "14")
            self.assertNotIn("private-download-token", json.dumps(state))
            ident = stored[1]["mediaId"]
            response = await self.request("media", dict(context, mediaId=ident))
            self.assertEqual(response, {"mime": "image/gif", "base64": encoded})
        # The original bytes remain usable offline and after reopening private storage.
        reopened = chat.History(os.path.join(self.temp.name, "history.sqlite"))
        self.assertEqual(reopened.media.find("101101", "private", "202202", ident)["bytes"], gif)
        reopened.db.close()
        state = await self.request("send", dict(context, text="图文", attachment={"type":"sticker", "mediaId":ident}))
        self.assertEqual(self.qq_sends[-1][1]["message"], [{"type":"text","data":{"text":"图文"}},
                            {"type":"image","data":{"file":"base64://" + encoded, "sub_type":1}}])
        state = await self.request("send", dict(context, text="", attachment={"type":"image", "dataUrl":"data:image/gif;base64,"+encoded}))
        upload = state["messages"][-1]["segments"][0]["mediaId"]
        self.assertEqual((await self.request("media", dict(context, mediaId=upload)))["base64"], encoded)
        await self.request("send", dict(context, attachment={"type":"face","id":"0"}))
        self.assertEqual(self.qq_sends[-1][1]["message"], [{"type":"face","data":{"id":"0"}}])
        await self.request("media", dict(context, kind="group",targetId="303303",mediaId=ident), 404)
        await self.request("media", dict(context, accountId="666666", mediaId=ident), 403)
        await self.request("send", dict(context,attachment={"type":"image","file":"/etc/shadow"}), 422)
        await self.request("send", dict(context,attachment={"type":"image","dataUrl":"data:image/png;base64,"+encoded}), 422)
        await self.request("permissions", {"contacts":dict(self.contacts, friends="")})
        await self.request("media", dict(context, mediaId=ident,contacts=self.contacts), 403)

    async def test_restore_old_nontext_message_in_same_qq_conversation(self):
        await self.online()
        context = {"accountId":"101101","kind":"group","targetId":"303303"}
        for ident in ("-300", "-301"):
            self.store.add("101101", "group", "303303", ident, "incoming", chat.media.LEGACY, "", int(time.time()))
            self.originals[ident] = {"message_id":int(ident), "self_id":101101,"message_type":"group",
                                     "group_id":303303 if ident == "-300" else 404404, "user_id":202202,
                                     "message":[{"type":"image","data":{"url":"file:///etc/shadow","file":"/etc/shadow"}},
                                                {"type":"face","data":{"id":"99999"}}]}
        await self.request("recover", dict(context, messageId="-301"), 409)
        state = await self.request("recover", dict(context, messageId="-300"))
        fixed = next(m for m in state["messages"] if m["id"] == "-300")
        self.assertEqual(fixed["segments"][0], {"type":"image"})
        self.assertEqual(fixed["segments"][1]["id"], "99999")
        self.assertNotIn("etc/shadow", json.dumps(state))
        self.assertEqual(self.store.usage("101101")["received"], 2)
        await until(lambda: not self.worker.recovery or self.worker.recovery.done())

    async def test_bad_media_sources_and_video_visual_controls(self):
        for url in ("http://127.0.0.1/x", "https://multimedia.nt.qq.com.evil.test/x",
                    "https://multimedia.nt.qq.com:8181/x", "https://a@multimedia.nt.qq.com/x",
                    "file:///etc/shadow", "https://wa.qq.com/unrelated", "https://gxh.vip.qq.com/other"):
            self.assertEqual(chat.media.cdn(url), "")
        self.assertEqual(chat.media.cdn("http://gchat.qpic.cn/abc"), "https://gchat.qpic.cn/abc")
        with self.assertRaises(chat.media.MediaError):
            chat.media.image_type(b"<svg></svg>")
        await self.online()
        png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jK1sAAAAASUVORK5CYII=")
        def capture(segment, source):
            self.assertEqual(segment["type"], "video")
            return "image/png", png, [png, png]
        with mock.patch.object(chat.media, "capture", side_effect=capture):
            self.push(dict(post_type="message",self_id=self.account,user_id=202202,message_type="private",message_id=606,
                           message=[{"type":"video","data":{"url":"https://multimedia.nt.qq.com/video","file_size":1024}}]))
            await until(lambda: self.store.usage("101101")["received"] and not self.worker.prefetching)
            rules = {"vision":False,"readVideos":True}
            values = await self.worker.visual_input(rules, "101101", "private", "202202", "606", "［视频］", lambda: True)
            self.assertEqual([v["type"] for v in values], ["text", "image_url", "image_url", "image_url"])
            self.assertTrue(all(v["image_url"]["url"].startswith("data:image/png;base64,") for v in values[1:]))
            plain = await self.worker.visual_input({}, "101101", "private", "202202", "606", "［视频］", lambda: True)
            self.assertEqual(plain, "［视频］")
            self.assertEqual((await self.request("state"))["messages"][-1]["segments"][0]["type"], "video")
            with mock.patch.object(self.worker, "media_data", side_effect=chat.Failure(502, "media_unavailable", "读取失败")):
                with self.assertRaisesRegex(chat.Failure, "未能取得"):
                    await self.worker.visual_input(rules, "101101", "private", "202202", "606", "［@本账号］［视频］", lambda: True)
                caption = await self.worker.visual_input(rules, "101101", "private", "202202", "606", "［视频］说明",
                                                         lambda: True, spoken="说明")
                self.assertEqual(caption, "说明")

    async def test_mention_only_cq_and_reply_to_authorized_history(self):
        await self.online()
        self.config["rules"].update(trigger="mention-or-wake-word", wakeWords="向日葵")
        await self.request("enable", {"config":self.config})
        async def group(ident, message):
            self.push(dict(post_type="message", self_id=self.account, user_id=202202, group_id=303303,
                           message_type="group", message_id=ident, message=message))
            await until(lambda: self.store.db.execute("SELECT 1 FROM messages WHERE id=?", (str(ident),)).fetchone())
        await group(710, "&#91;CQ:at,qq=101101&#93;")
        self.assertEqual(self.qq_sends, [])
        await group(711, "[CQ:at,qq=101101]")
        await until(lambda: len(self.qq_sends) == 1 and not self.worker.thinking)
        self.assertEqual(self.model_calls[0]["messages"][-1], {"role":"user","content":"［@本账号］"})
        await group(712, [{"type":"reply","data":{"id":"201"}},{"type":"text","data":{"text":"收到"}}])
        await until(lambda: len(self.qq_sends) == 2 and not self.worker.thinking)
        self.assertIn("测试模型回复", self.model_calls[1]["messages"][-1]["content"])
        self.assertIn("收到", self.model_calls[1]["messages"][-1]["content"])

    async def test_official_pro_skips_only_visual_input_and_keeps_selected_model(self):
        await self.online()
        self.expected_model = "deepseek-v4-pro"
        self.config["model"].update(baseUrl="https://api.deepseek.com/v1",model=self.expected_model)
        self.config["rules"].update(vision=True, readVideos=True, memory=False)
        await self.request("enable", {"config":self.config})
        raw = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
        capture = ("image/gif", raw, [])
        caption = {"type":"text","data":{"text":"刚发了动图"}}
        image = {"type":"image","data":{"url":"https://gchat.qpic.cn/sample","summary":"不要把标签当成画面"}}
        video = {"type":"video","data":{"url":"https://multimedia.nt.qq.com/sample"}}
        post = chat.post
        async def fake_official(url, token, payload, timeout):
            self.assertIn(url, ["https://api.deepseek.com/v1/chat/completions", self.model_url + "/chat/completions"])
            return await post(self.model_url + "/chat/completions", token, payload, timeout)
        def incoming(ident, parts):
            self.push(dict(post_type="message",self_id=self.account,user_id=202202,message_type="private",
                           message_id=ident,message=parts))
        with mock.patch.object(chat, "post", fake_official), mock.patch.object(chat.media, "capture", return_value=capture):
            incoming(720, [image])
            await until(lambda: any("deepseek-flash" in row["message"] for row in self.worker.logs))
            self.assertEqual(self.qq_sends, [])
            self.assertEqual(self.model_calls, [])
            incoming(721, [video, caption])
            await until(lambda: len(self.qq_sends) == 1 and not self.worker.thinking)
            self.assertEqual(self.model_calls[-1]["messages"][-1]["content"], "刚发了动图")
            self.assertEqual(self.model_calls[-1]["model"], "deepseek-v4-pro")
            state = await self.request("state")
            self.assertEqual(next(m for m in state["messages"] if m["id"]=="720")["segments"][0]["type"], "image")
            self.assertIn("发送者的文字", state["logs"][-2]["message"])
            self.assertIn("QQ 已确认发送", state["logs"][-1]["message"])
            incoming(722, [caption])
            await until(lambda: len(self.qq_sends) == 2 and not self.worker.thinking)
            self.assertEqual(self.model_calls[-1]["messages"][-1]["content"], "刚发了动图")
            # A compatible vendor endpoint with the same model ID may support images.
            self.config["model"]["baseUrl"] = self.model_url
            await self.request("enable", {"config":self.config})
            incoming(723, [image, caption])
            await until(lambda: len(self.qq_sends) == 3 and not self.worker.thinking)
            content = self.model_calls[-1]["messages"][-1]["content"]
            self.assertEqual(content[1]["type"], "image_url")
            self.assertTrue(content[1]["image_url"]["url"].startswith("data:image/"))

    @unittest.skipUnless(os.path.isfile("/usr/bin/ffmpeg") and os.path.isfile("/usr/bin/ffprobe"),
                         "requires the image's FFmpeg and ffprobe")
    async def test_video_frames_are_taken_from_different_times(self):
        filename = os.path.join(self.temp.name, "sample.mp4")
        subprocess.run(["/usr/bin/ffmpeg","-v","error","-f","lavfi","-i","testsrc2=size=96x64:rate=8",
                        "-t","2","-threads","1","-c:v","mpeg4",filename],check=True)
        frames = chat.media.video_frames(Path(filename).read_bytes())
        self.assertEqual(len(set(frames)), 3)
        self.assertTrue(all(chat.media.image_type(frame) == "image/png" for frame in frames))
        gif = subprocess.run(["/usr/bin/ffmpeg","-v","error","-i",filename,"-threads","1","-f","gif","pipe:1"],
                             check=True, stdout=subprocess.PIPE).stdout
        gif_frames = chat.media.sampled_frames(gif, "gif")
        self.assertEqual(len(set(gif_frames)), 3)
        self.assertTrue(all(chat.media.image_type(frame) == "image/png" for frame in gif_frames))

    async def test_operator_replaces_a_waiting_or_expired_code_and_only_displays_a_different_code(self):
        route = "/api/QQLogin/RefreshQRcode"
        self.delay_replacement = True
        self.refresh_delay = 0.08
        for action in ("login", "refresh", "state"):
            self.assertEqual((await self.request(action))["login"]["qrUrl"], self.qr)
        self.assertNotIn(route, self.routes)
        manual = (await self.request("refresh-qr"))["login"]
        self.assertEqual(manual["phase"], "preparing")
        self.assertNotIn("qrUrl", manual)
        await self.worker.web.operation
        same = (await self.request("refresh"))["login"]
        self.assertEqual(same["phase"], "error")
        self.assertNotIn("qrUrl", same)
        self.web_status["qrcodeurl"] = "next-native-code"
        self.assertEqual((await self.request("refresh"))["login"]["qrUrl"], "next-native-code")
        self.web_status["loginError"] = "二维码已过期，请刷新"
        self.assertEqual((await self.request("refresh"))["login"]["phase"], "expired")
        self.delay_replacement = False
        self.assertEqual((await self.after_login_operation("refresh-qr"))["login"]["qrUrl"], "test-replacement-qr")
        self.assertEqual(self.routes.count(route), 2)

    async def test_obsolete_manual_refresh_preserves_new_qr_scanned_and_online_sessions(self):
        route = "/api/QQLogin/RefreshQRcode"
        for authoritative in ({"qrcodeurl": "already-changed"}, {"loginPhase": "qrcode_scanned"},
                              {"qrLoginAccepted": True}, {"isLogin": True}):
            self.web_status = dict(qrcodeurl=self.qr, loginPhase="waiting_qrcode", isLogin=False)
            self.assertEqual((await self.request("refresh"))["login"]["qrUrl"], self.qr)
            self.web_status.update(authoritative)
            login = (await self.request("refresh-qr"))["login"]
            self.assertNotEqual(login.get("qrUrl"), self.qr)
            self.assertNotIn(route, self.routes)

    async def test_expired_qr_is_hidden_until_replaced(self):
        self.web_status["loginError"] = "二维码已过期，请刷新"
        self.delay_replacement = True
        for action in ("refresh", "login", "login", "refresh"):
            state = await self.request(action)
            self.assertEqual(state["login"]["phase"], "expired")
            self.assertNotIn("qrUrl", state["login"])
        self.assertNotIn("/api/QQLogin/RefreshQRcode", self.routes)
        self.web_status.update(qrcodeurl="test-second-code", loginError="")
        self.assertEqual((await self.request("refresh"))["login"]["qrUrl"], "test-second-code")

    async def test_manual_and_saved_persona(self):
        await self.online()
        state = await self.request("sync")
        self.assertEqual({item["name"] for item in state["directory"]}, {"测试好友", "测试群"})
        await self.request("verify", {"config": self.config})
        await self.request("send", dict(kind="private", targetId="202202", accountId="101101", text="[CQ:at,qq=all]"))
        self.assertEqual(self.qq_sends[0][1]["message"], [{"type": "text", "data": {"text": "[CQ:at,qq=all]"}}])
        await self.request("enable", {"config": self.config})
        self.message(1, "group")
        self.message(2, "group", True)
        self.message(2, "group", True)
        self.message(3, "private", sender=999999)
        await until(lambda: not self.worker.thinking and self.store.usage("101101")["sent"] == 2)
        state = await self.request("state")
        self.assertEqual([item["text"] for item in state["messages"]], [
            "[CQ:at,qq=all]", "收到的消息 1", "收到的消息 2", "测试模型回复"])
        self.assertEqual(len(self.model_calls), 2)
        messages = self.model_calls[1]["messages"]
        self.assertEqual(json.loads(messages[1]["content"])["source"], "Elysium OS 系统时钟")
        self.assertEqual([messages[0], *messages[2:]], [
            {"role": "system", "content": "角色甲\n\n用户保存的设定\n\n用户保存的语气\n\n用户保存的边界\n\n用户保存的回复规则"},
            {"role": "user", "content": "收到的消息 1"}, {"role": "user", "content": "收到的消息 2"}])
        self.assertEqual(self.qq_sends[1][0], "send_group_msg")
        self.assertEqual(state["usage"]["tokens"], 17)
        second = chat.History(os.path.join(self.temp.name, "history.sqlite"))
        self.assertEqual(second.usage("101101")["received"], 2)
        second.db.close()
        await self.request("send", dict(kind="group", targetId="202202", accountId="101101", text="test"), 403)
        await self.request("send", dict(kind="group", targetId="303303", accountId="999999", text="test"), 409)

    async def test_pause_and_account_change(self):
        await self.online()
        await self.request("enable", {"config": self.config})
        self.model_gate.clear()
        self.message(10, "private")
        await until(lambda: len(self.model_calls) == 1)
        await self.request("pause")
        self.model_gate.set()
        await until(lambda: not self.worker.thinking)
        self.assertEqual(self.qq_sends, [])
        self.account = 777777
        await self.request("sync")
        self.assertEqual((await self.request("state"))["messages"], [])
        await self.request("enable", {"config": self.config}, 409)
        self.model_fail = True
        await self.request("verify", {"config": self.config}, 502)

    async def test_complete_endpoint_and_safe_provider_errors(self):
        model = self.config["model"]
        for suffix in ("", "/", "/chat/completions", "/chat/completions/"):
            model["baseUrl"] = self.model_url + suffix
            await self.request("verify", {"config": self.config})
            self.assertEqual(self.routes[-1], "/v1/chat/completions")
        for status, code, expected_status, expected_code in (
            (401, "", 422, "model_auth"), (403, "", 422, "model_auth"),
            (402, "", 422, "model_quota"), (429, "insufficient_quota", 422, "model_quota"),
            (200, "insufficient_quota", 422, "model_quota"), (429, "rate_limit_exceeded", 429, "model_rate_limited"),
            (400, "model_not_found", 422, "model_not_found"), (404, "", 422, "model_not_found"),
            (405, "", 422, "model_endpoint"), (307, "", 422, "model_endpoint"),
            (422, "", 422, "model_request"), (408, "", 504, "model_timeout"), (503, "", 502, "model_upstream")
        ):
            with self.subTest(status=status, code=code):
                self.model_response = (status, {"error": {"type": code, "message": "private-upstream-body model-token"}})
                failure = await self.request("verify", {"config": self.config}, expected_status)
                self.assertEqual(failure["error"], expected_code)
                for private in ("private-upstream-body", "model-token", self.model_url):
                    self.assertNotIn(private, json.dumps(failure))
        for reply in (b"private-upstream-body", {"choices": []}, {"choices": [{"message": {"content": None}}]}):
            self.model_response = (200, reply)
            failure = await self.request("verify", {"config": self.config}, 502)
            self.assertEqual(failure["error"], "model_response")
            self.assertNotIn("private-upstream-body", json.dumps(failure))

    async def test_transport_errors_and_failed_auto_reply(self):
        for reason, status, code in [(TimeoutError(), 504, "model_timeout"),
                                     (ConnectionRefusedError(), 502, "model_connection"),
                                     (chat.ssl.SSLCertVerificationError(), 502, "model_tls")]:
            with self.subTest(code=code), mock.patch.object(chat, "post", side_effect=urllib.error.URLError(reason)):
                failure = await self.request("verify", {"config": self.config}, status)
                self.assertEqual(failure["error"], code)
        await self.online()
        await self.request("enable", {"config": self.config})
        self.model_response = (401, {"error": {"message": "private-upstream-body model-token"}})
        self.message(19, "private")
        await until(lambda: any(row["level"] == "error" for row in self.worker.logs))
        state = await self.request("state")
        self.assertIn("API 密钥", state["logs"][-1]["message"])
        self.assertNotIn("model-token", json.dumps(state["logs"]))
        self.assertNotIn("private-upstream-body", json.dumps(state["logs"]))
        self.assertEqual(self.qq_sends, [])

    async def test_reconnect_does_not_repeat_unconfirmed_send(self):
        await self.online()
        await self.request("enable", {"config": self.config})
        self.drop_receipt = True
        error = await self.request("send", dict(kind="private", targetId="202202", accountId="101101",
                                                text="测试回执丢失"), 503)
        self.assertEqual(error["error"], "qq_interrupted")
        await until(lambda: len(self.worker.directory) == 2)
        state = await self.request("state")
        self.assertEqual(len(self.qq_sends), 1)
        self.assertFalse(state["enabled"])
        self.assertTrue(state["replyRestoreBlocked"])
        self.assertEqual(state["usage"]["sent"], 0)
        restore = {"accountId":str(self.account), "config":self.config}
        self.assertFalse((await self.request("restore-enabled", restore))["restoreEligible"])
        replay = chat.Worker(self.store, self.bot, self.worker.web)
        await replay.sync()
        self.assertFalse((await replay.action("restore-enabled", restore))["enabled"])

    async def test_saved_replies_restore_only_for_live_account_and_new_messages(self):
        restore = {"accountId":str(self.account), "config":self.config}
        self.assertFalse((await self.request("restore-enabled", restore))["enabled"])
        self.assertFalse((await self.request("state"))["replyRestoreBlocked"])
        await self.online()
        status = await self.request("reply-status")
        self.assertEqual(status, {"enabled":False, "restoreEligible":True,
                                  "qq":{"phase":"online", "accountId":str(self.account)}})
        self.assertFalse((await self.request("restore-enabled", dict(restore, accountId="88888")))["enabled"])
        self.assertTrue((await self.request("restore-enabled", restore))["enabled"])
        revision = self.worker.revision
        self.assertTrue((await self.request("restore-enabled", restore))["enabled"])
        self.assertEqual(revision, self.worker.revision)
        self.push(dict(post_type="message", self_id=self.account, user_id=202202, message_id=700,
                       message_type="private", time=int(time.time())-100, message="离线时的消息"))
        self.message(701, "private")
        await until(lambda: self.store.usage(str(self.account))["sent"] == 1)
        self.assertEqual(len(self.model_calls), 1)
        self.worker.disconnect()
        self.assertNotIn("resumeToken", await self.request("pause", {"forSettings":True}))
        await self.worker.sync()
        self.assertTrue((await self.request("restore-enabled", restore))["enabled"])
        await self.request("pause")
        self.assertNotIn("resumeToken", await self.request("pause", {"forSettings":True}))
        replay = chat.Worker(self.store, self.bot, self.worker.web)
        await replay.sync()
        self.assertFalse((await replay.action("restore-enabled", restore))["enabled"])
        await replay.action("enable", {"config":self.config})
        replay.disconnect()
        await replay.sync()
        self.assertTrue((await replay.action("restore-enabled", restore))["enabled"])

    async def test_unfinished_delivery_survives_restart_and_manual_send(self):
        await self.online()
        restore = {"accountId":str(self.account), "config":self.config}
        # A prior process terminated after dispatch and before its receipt.
        with self.store.db:
            self.store.db.execute("INSERT INTO reply_restore_blocks VALUES(?,?)", (str(self.account), "previous-delivery"))
        self.assertFalse((await self.request("restore-enabled", restore))["enabled"])
        await self.request("send", dict(kind="private", targetId="202202", accountId=str(self.account), text="手动确认"))
        self.assertTrue((await self.request("state"))["replyRestoreBlocked"])
        self.assertTrue((await self.request("enable", {"config":self.config}))["enabled"])
        self.assertFalse((await self.request("state"))["replyRestoreBlocked"])

    async def test_restore_cannot_race_pause_or_reinstate_revoked_access(self):
        await self.online()
        restore = {"accountId":str(self.account), "config":self.config}
        observed, release = asyncio.Event(), asyncio.Event()
        identity = self.worker.identity
        async def waiting_identity():
            observed.set()
            await release.wait()
            return await identity()
        with mock.patch.object(self.worker, "identity", side_effect=waiting_identity):
            pending = asyncio.create_task(self.request("restore-enabled", restore))
            await observed.wait()
            await self.request("pause")
            release.set()
            self.assertFalse((await pending)["enabled"])
        await self.request("enable", {"config":self.config})
        self.worker.social.departed(str(self.account), {("private","202202")})
        self.assertFalse((await self.request("restore-enabled", restore))["enabled"])
        await self.request("enable", {"config":self.config})
        self.account = 888888
        await self.worker.sync()
        self.assertFalse((await self.request("restore-enabled", restore))["enabled"])
        self.account = 101101
        await self.worker.sync()
        self.assertFalse((await self.request("restore-enabled", restore))["enabled"])

    async def test_quota_and_keywords(self):
        await self.online()
        self.config["rules"].update(trigger="wake-word", wakeWords="其它；消息 42", dailyLimit=1, memory=False)
        await self.request("enable", {"config": self.config})
        self.message(41, "private")
        self.message(42, "private")
        self.message(420, "private")
        await until(lambda: not self.worker.thinking and self.store.usage("101101")["sent"] == 1)
        self.assertEqual(len(self.qq_sends), 1)
        self.assertEqual(len(self.model_calls), 1)
        self.assertEqual(len(self.model_calls[0]["messages"]), 3)
        self.config["rules"].update(quietHours=True, quietStart="00:00", quietEnd="00:00", dailyLimit=0)
        await self.request("enable", {"config": self.config})
        self.message(421, "private")
        await until(lambda: self.store.usage("101101")["received"] == 4)
        self.assertEqual(len(self.model_calls), 1)
        self.assertEqual(chat.prompt({"persona": {}, "rules": {}}, "消息", []), [{"role": "user", "content": "消息"}])

    async def test_native_clock_is_fresh_for_indirect_and_direct_questions_without_tools(self):
        await self.online()
        self.config["rules"].update(memory=False, webSearch=False, readWebPages=False)
        await self.request("enable", {"config": self.config})
        zone = datetime.timezone(datetime.timedelta(hours=8))
        readings = [datetime.datetime(2026, 11, 26, 23, 59, 58, tzinfo=zone),
                    datetime.datetime(2026, 11, 27, 0, 0, 3, tzinfo=zone),
                    datetime.datetime(2026, 11, 27, 12, 34, 0, tzinfo=zone)]
        with mock.patch.object(chat.turn_tools, "datetime", wraps=datetime) as device:
            # Model two local OS clock readings on opposite sides of midnight.
            device.datetime.now.side_effect = [mock.Mock(astimezone=lambda now=now: now)
                                               for now in (readings[0], readings[1], readings[1],
                                                           readings[2], readings[2])]
            questions = ("按路由器时钟，这会儿该说早安还是晚安？", "现在几点？", "请问现在几点钟了？")
            for index, question in enumerate(questions):
                if index == 1:
                    self.model_response = (200, {"choices": [{"message": {"content": "我无法获取准确时间。"}}]})
                elif index == 2:
                    self.model_response = (200, {"choices": [{"message": {"content": "现在是 00:00 哦。"}}]})
                self.push(dict(post_type="message", self_id=self.account, user_id=202202, message_type="private",
                               message_id=910 + index, message=[{"type":"text", "data":{"text":question}}]))
                await until(lambda: len(self.qq_sends) == index + 1 and not self.worker.thinking)
        self.assertEqual(len(self.model_calls), 3)
        for index, request in enumerate(self.model_calls):
            self.assertNotIn("tools", request)
            clock = json.loads(request["messages"][1]["content"])
            self.assertEqual(clock, {"source": "Elysium OS 系统时钟", "localTime": readings[index].isoformat(),
                                     "weekday": ("星期四", "星期五", "星期五")[index]})
        state = await self.request("state")
        self.assertNotIn("Elysium OS 系统时钟", str(state["messages"]))
        self.assertEqual(self.qq_sends[1][1]["message"][0]["data"]["text"],
                         "设备本地时间 2026-11-27 00:00:03+08:00，星期五。")
        self.assertEqual(self.qq_sends[2][1]["message"][0]["data"]["text"], "现在是 12:34 哦。")

    async def test_running_group_rules_edit_with_at_and_literal_commas(self):
        await self.online()
        self.config["rules"].update(trigger="wake-word", wakeWords="爱莉；\n，，;,,", privateReplies=False)
        self.config["rules"]["memory"] = False
        await self.request("enable", {"config": self.config})
        paused = await self.request("pause", {"forSettings": True})
        self.assertFalse(paused["enabled"])
        self.config["rules"]["instructions"] = "面板中新保存的指引"
        payload = {"resumeToken": paused["resumeToken"], "config": self.config}
        self.assertTrue((await self.request("apply-settings", payload))["enabled"])
        def group(ident, text):
            self.push(dict(post_type="message", self_id=self.account, user_id=202202,
                           group_id=303303, message_type="group", message_id=ident,
                           message=[{"type":"at", "data":{"qq":str(self.account)}},
                                    {"type":"text", "data":{"text":text}}]))
        group(501, "爱莉，能看到信息吗")
        group(502, "只有一个逗号，")
        group(503, "，，")
        group(504, ",,")
        await until(lambda: self.store.usage(str(self.account))["sent"] == 3)
        self.assertEqual(len(self.model_calls), 3)
        self.assertTrue(all("面板中新保存的指引" in call["messages"][0]["content"] for call in self.model_calls))
        token = (await self.request("pause", {"forSettings": True}))["resumeToken"]
        await self.request("pause")
        self.assertFalse((await self.request("apply-settings", {"resumeToken":token,"config":self.config}))["enabled"])
        self.assertNotIn("resumeToken", await self.request("pause", {"forSettings":True}))


if __name__ == "__main__":
    unittest.main()
