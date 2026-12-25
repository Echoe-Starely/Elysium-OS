"""Exercise 15 simulated UTC days of X/B subscriptions with local model, browser and QQ fixtures.

Run under Linux with libsodium in a network namespace containing only loopback:

    unshare -n python3 -B tests/native_chat_endurance.py [--output new-result.json]

The runtime, scheduler, credential encryption and SQLite delivery journals are real. The
fixtures supply platform content, model replies, remote publications and the QQ inbox.
"""
import argparse
import asyncio
import base64
import hashlib
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "platform/openwrt/package/elysiumd/files"
sys.path.insert(0, str(RUNTIME))

from chat_social_runtime import CredentialVault, SocialError, SocialRuntime
from chat_social_service import PlatformService
from test_social_qq import OfflineBot
from worker import History, Worker

START = int(datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp())
DAYS = 15
FEED_DAYS = 8
FEED_HOURS = (2, 10, 18)
EXPECTED_PER_PLATFORM = FEED_DAYS * len(FEED_HOURS)
DAILY_QUOTA = 2
RESTART_HOURS = (11, 39, 77, 121, 143, 170, 199, 215, 250, 282, 316)
FRAME_TIMES = (0, 13, 26, 39)
BOT = "900"
MAIN = "100"
BILI_MAIN_UID = "56789"
PROFILE = f"qq-{BOT}-{MAIN}"
PLATFORMS = ("x", "bilibili")


class Clock:
    def __init__(self):
        self.hour = 0

    def now(self):
        return START + self.hour * 3600


class OfflinePlatforms:
    def __init__(self, clock):
        self.clock = clock
        self.logins = Counter()
        self.counts = Counter()
        self.submits = Counter()
        self.accepted_per_day = Counter()
        self.published = {}

    def login(self, platform, owner):
        assert owner == PROFILE
        self.logins[platform] += 1
        return {"sessionId": "grant-" + platform, "identity": "account-" + platform, "phase": "authorized"}

    def check_grant(self, platform, owner, session):
        assert owner == PROFILE and session == "grant-" + platform and self.logins[platform] == 1

    def disconnected(self, platform):
        day, hour = divmod(self.clock.hour, 24)
        last_offline_hour = 16 if platform == "x" else 20
        return day in (1, 4, 7) and hour <= last_offline_hour

    def require_connection(self, platform):
        if self.disconnected(platform):
            self.counts["offline_" + platform] += 1
            raise SocialError("browser_unavailable", "Fixture disconnected before dispatch.")

    def refresh(self, platform, owner, session):
        self.check_grant(platform, owner, session)
        self.counts["refresh_" + platform] += 1
        self.require_connection(platform)
        return {"sessionId": session}

    def snapshot(self, platform, owner, session):
        self.check_grant(platform, owner, session)
        self.require_connection(platform)
        self.counts["snapshot_" + platform] += 1
        items = []
        for day in range(FEED_DAYS):
            for slot, hour in enumerate(FEED_HOURS):
                if day * 24 + hour > self.clock.hour:
                    continue
                number = day * len(FEED_HOURS) + slot + 1
                if platform == "x":
                    item_id = str(10000 + number)
                    items.append({"id": item_id, "text": "fixture " + item_id, "author": "maker",
                                  "url": "https://x.com/maker/status/" + item_id})
                else:
                    item_id = f"BV{number:010d}"
                    items.append({"bvid": item_id, "title": "fixture " + item_id, "author": "maker",
                                  "url": "https://www.bilibili.com/video/" + item_id + "/"})
        # Older items disappear from the moving feed while the durable queue is catching up.
        return {"items": list(reversed(items[-6:]))}

    def material(self, platform, owner, session, item_id):
        self.check_grant(platform, owner, session)
        self.require_connection(platform)
        if platform == "x":
            return {"thread": [{"id": item_id, "text": "full " + item_id, "relation": "root"}]}
        frames = []
        for at in FRAME_TIMES:
            data = b"\xff\xd8\xff" + f"{item_id}/{at}".encode() * 420 + b"\xff\xd9"
            frames.append({"at": at, "dataUrl": "data:image/jpeg;base64," + base64.b64encode(data).decode()})
        return {"frames": frames}

    def action(self, platform, owner, session, name, payload):
        self.check_grant(platform, owner, session)
        item = payload["item"]
        assert platform == "bilibili" and name == "mention" and item["targetUid"] == BILI_MAIN_UID
        request_id, item_id = payload["requestId"], item["itemId"]
        if payload.get("reconcileOnly"):
            self.counts["b_lookup"] += 1
            assert self.published[request_id][0] == item_id
            if self.disconnected(platform):
                self.counts["b_lookup_failure"] += 1
                raise SocialError("publication_uncertain", "Fixture receipt lookup unavailable.")
            return {"ok": True, "platformId": self.published[request_id][1]}
        self.require_connection(platform)
        self.submits[request_id] += 1
        assert self.submits[request_id] == 1 and request_id not in self.published
        number = int(item_id[2:])
        remote_id = str(90000000 + number)
        self.published[request_id] = (item_id, remote_id)
        self.accepted_per_day[self.clock.hour // 24 + 1] += 1
        if number % 3 == 0:
            self.counts["b_ack_lost"] += 1
            raise SocialError("publication_uncertain", "Fixture accepted the post and lost its acknowledgement.")
        return {"ok": True, "platformId": remote_id}


class InterruptedQQ(OfflineBot):
    def __init__(self, clock):
        super().__init__()
        self.clock = clock
        self.counts = Counter()
        self.fail_next_lookup = False

    async def call(self, method, args=None):
        day, hour = divmod(self.clock.hour, 24)
        if method == "get_login_info" and day in (1, 3, 6, 8) and hour <= 16:
            self.counts["identity_offline"] += 1
            raise OSError("Fixture offline before QQ dispatch.")
        if method == "send_private_msg":
            assert str(args["user_id"]) == MAIN
            self.drop = (self.sends + 1) % 4 == 0
            if self.drop:
                self.counts["ack_lost"] += 1
                self.fail_next_lookup = True
        if method == "get_friend_msg_history":
            self.counts["history_lookup"] += 1
            if self.fail_next_lookup:
                self.fail_next_lookup = False
                self.counts["history_offline"] += 1
                raise OSError("Fixture QQ history unavailable.")
        return await super().call(method, args)


class EnduranceRun:
    def __init__(self, directory):
        self.directory = directory
        self.key = directory / "synthetic-vault"
        self.key.write_text("d1" * 32, encoding="ascii")
        self.clock = Clock()
        self.qq = InterruptedQQ(self.clock)
        self.browser = OfflinePlatforms(self.clock)
        self.model_calls = Counter()
        self.blocked_by_quota = Counter()
        self.daily_counts = {}
        self.restarts = []
        self.ticks = 0

    async def complete(self, config, messages):
        assert config["model"] == "fixture"
        content = messages[-1]["content"]
        doc = json.loads(content[0]["text"] if isinstance(content, list) else content)
        if "candidates" in doc:
            self.model_calls[doc["platform"] + "_select"] += 1
            return json.dumps([card["id"] for card in doc["candidates"]]), 0
        evidence = doc["evidence"]
        if evidence["platform"] == "bilibili":
            assert isinstance(content, list) and sum(part["type"] == "image_url" for part in content) == len(FRAME_TIMES)
        if "公开交流" in messages[0]["content"]:
            self.model_calls["b_draft"] += 1
            return json.dumps({"text": "source " + evidence["id"]}), 0
        self.model_calls[evidence["platform"] + "_summary"] += 1
        return "fixture summary " + evidence["id"], 0

    async def open_worker(self):
        self.history = History(str(self.directory / "qq.sqlite"))
        self.worker = Worker(self.history, self.qq, None)
        self.worker.account = BOT
        self.worker.login = {"phase": "online"}
        self.worker.directory = {("private", MAIN): {}}
        self.service = PlatformService(self.worker, self.complete, self.directory, CredentialVault(self.key),
                                       self.browser, now=self.clock.now)
        self.worker.social_runtime = self.service
        config = {"contacts": {"accountId": BOT, "friends": MAIN},
                  "rules": {"behavior": {"closeFriendAccountId": BOT, "closeFriendQq": MAIN}},
                  "model": {"model": "fixture"}}
        await self.worker.action("platform-context", {"accountId": BOT, "config": config})

    async def close_worker(self):
        await self.service.close()
        self.history.db.close()

    def query_platform(self, platform, sql):
        path = self.directory / f"social-{PROFILE}-{platform}.sqlite"
        db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
        try:
            return db.execute(sql).fetchall()
        finally:
            db.close()

    async def command(self, platform, operation, **options):
        return await self.worker.action("platform", {"platform": platform, "op": operation, "accountId": BOT,
                                                     "expectedMainQq": MAIN, **options})

    async def run(self):
        await self.open_worker()
        try:
            for platform in PLATFORMS:
                assert (await self.command(platform, "login"))["loggedIn"]
                options = {"autoAction": "mention", "mainUid": BILI_MAIN_UID} if platform == "bilibili" else {}
                subscription = await self.command(platform, "subscribe", interest="fixture", intervalSeconds=3600,
                                                  dailyQuota=DAILY_QUOTA, **options)
                assert subscription["enabled"]
            for hour in range(DAYS * 24):
                self.clock.hour = hour
                if hour in RESTART_HOURS:
                    await self.close_worker()
                    await self.open_worker()
                    self.restarts.append(hour)
                    for platform in PLATFORMS:
                        status = await self.command(platform, "status")
                        assert status["loggedIn"] and status["enabled"]
                for _ in range(2):
                    await self.service.tick()
                    self.ticks += 1
                    for platform in PLATFORMS:
                        if self.query_platform(platform, "SELECT 1 FROM social_jobs WHERE last_error='quota_exceeded' LIMIT 1"):
                            self.blocked_by_quota[platform] += 1
                if hour % 24 == 23:
                    frames, = self.query_platform("bilibili", """SELECT count(*) FROM social_items
                                                  WHERE instr(payload,'data:image/jpeg;')>0""")[0]
                    self.daily_counts[hour // 24 + 1] = [self.qq.sends, len(self.browser.published), frames]
            return self.results()
        finally:
            await self.close_worker()

    def check_outboxes(self):
        delivery_keys = set()
        quota_charges = {}
        for platform in PLATFORMS:
            rows = self.query_platform(platform, """SELECT platform,account_id,item_id,destination,status,delivered_at
                                                  FROM social_outbox""")
            assert len(rows) == EXPECTED_PER_PLATFORM, (platform, len(rows), self.daily_counts)
            for source, account, item_id, destination, status, sent_at in rows:
                assert account == PROFILE and destination == "qq:" + MAIN and status == "delivered" and sent_at >= START
                delivery_keys.add(SocialRuntime.delivery_id({"platform": source, "accountId": account,
                                                            "itemId": item_id, "destination": destination}))
            quota = self.query_platform(platform, "SELECT day,kind,used,quota FROM social_quota")
            assert len({day for day, *_ in quota}) >= FEED_DAYS
            totals = Counter()
            for _, kind, used, limit in quota:
                assert 0 <= used <= limit == DAILY_QUOTA
                totals[kind] += used
            quota_charges[platform] = totals
            assert self.query_platform(platform, "SELECT count(*) FROM social_candidates") == [(0,)]
            assert self.query_platform(platform, "PRAGMA integrity_check") == [("ok",)]
        return delivery_keys, quota_charges

    def check_qq_receipts(self, delivery_keys):
        receipts = self.history.db.execute("""SELECT delivery_id,marker,account,target,message_id,body_digest
                                            FROM social_qq_receipts""").fetchall()
        assert {row["delivery_id"] for row in receipts} == delivery_keys
        assert len(receipts) == len(delivery_keys) == len(PLATFORMS) * EXPECTED_PER_PLATFORM
        inbox = Counter()
        for message in self.qq.messages:
            text = message["message"][0]["data"]["text"]
            inbox[text.splitlines()[-1], str(message["message_id"]), hashlib.sha256(text.encode()).hexdigest()] += 1
        assert len(inbox) == len(self.qq.messages) == self.qq.sends == len(delivery_keys)
        for _, marker, account, target, message_id, digest in receipts:
            assert account == BOT and target == MAIN and inbox[marker, message_id, digest] == 1
        assert [row[0] for row in self.history.db.execute("PRAGMA integrity_check")] == ["ok"]

    def check_publications(self):
        jobs = self.query_platform("bilibili", """SELECT id,status,json_extract(payload,'$.executionId'),
                                  json_extract(payload,'$.itemId'),json_extract(payload,'$.platformId')
                                  FROM social_jobs WHERE kind='auto_action'""")
        unfinished = [(job_id, state, item_id) for job_id, state, _, item_id, _ in jobs if state != "done"]
        assert len(jobs) == len(self.browser.published) == EXPECTED_PER_PLATFORM, (unfinished, self.daily_counts)
        for job_id, state, execution_id, item_id, remote_id in jobs:
            key = f"job:{job_id}:{execution_id}"
            assert state == "done" and self.browser.published[key] == (item_id, remote_id)
            assert self.browser.submits[key] == 1
        posted = sorted(int(item_id[2:]) for item_id, _ in self.browser.published.values())
        assert posted == list(range(1, EXPECTED_PER_PLATFORM + 1))
        actual = [self.browser.accepted_per_day[day] for day in range(1, DAYS + 1)]
        assert sum(actual) == EXPECTED_PER_PLATFORM and max(actual) <= DAILY_QUOTA, actual
        return actual

    def results(self):
        keys, charges = self.check_outboxes()
        self.check_qq_receipts(keys)
        actual = self.check_publications()
        rows = self.query_platform("bilibili", "SELECT json_extract(payload,'$.material.frames') FROM social_items")
        frames = [frame for (encoded,) in rows for frame in json.loads(encoded)]
        assert len(frames) == len(FRAME_TIMES) * EXPECTED_PER_PLATFORM
        assert all(re.fullmatch("[a-f0-9]{64}", frame["sha256"]) and "dataUrl" not in frame for frame in frames)
        assert self.browser.logins == {"x": 1, "bilibili": 1}
        assert self.browser.counts["offline_x"] and self.browser.counts["offline_bilibili"]
        assert self.qq.counts["ack_lost"] == len(keys) // 4 and self.browser.counts["b_ack_lost"] == EXPECTED_PER_PLATFORM // 3
        assert self.qq.counts["identity_offline"] and self.qq.counts["history_offline"]
        assert self.browser.counts["b_lookup"] >= self.browser.counts["b_ack_lost"]
        assert self.blocked_by_quota["bilibili"] and self.ticks == 720 and tuple(self.restarts) == RESTART_HOURS
        return {
            "network_interfaces": [name for _, name in socket.if_nameindex()],
            "hours": self.clock.hour + 1, "generated_days": FEED_DAYS, "generated_utc_hours": FEED_HOURS,
            "scheduler_ticks": self.ticks, "sqlite_restart_hours": self.restarts, "logins": self.browser.logins,
            "quota_per_kind_platform_day": DAILY_QUOTA, "quota_blocks": self.blocked_by_quota, "charges": charges,
            "daily_b_actual_accepts": actual, "b_fixture_accepted": len(self.browser.published),
            "qq_verified_keys": len(keys), "qq_fixture_accepted": self.qq.sends, "qq_faults": self.qq.counts,
            "browser_counts": self.browser.counts, "model_calls": self.model_calls,
            "frame_hashes": len(frames), "raw_jpeg_urls": 0, "day_end_qq_b_frame_rows": self.daily_counts,
        }


def source_commit():
    git_dir = ROOT / ".git"
    if not git_dir.exists():
        return None
    if git_dir.is_file():
        pointer = git_dir.read_text(encoding="utf-8").strip()
        if not pointer.startswith("gitdir: "):
            raise ValueError("Unrecognized Git worktree pointer.")
        target = pointer.removeprefix("gitdir: ")
        if re.match(r"^[A-Za-z]:[\\/]", target):
            # Linked worktrees prepared by Git for Windows store Windows absolute paths.
            target = subprocess.check_output(["wslpath", "-u", target], text=True).strip()
        git_dir = (ROOT / target).resolve()
    return subprocess.check_output(
        ["git", "-c", f"safe.directory={ROOT}", "--git-dir", str(git_dir), "--work-tree", str(ROOT), "rev-parse", "HEAD"],
        text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Write the result to a new JSON file.")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions must be enabled.")
    if not sys.platform.startswith("linux") or {name for _, name in socket.if_nameindex()} != {"lo"}:
        parser.error("Run in a Linux network namespace containing only loopback (unshare -n).")
    os.environ["TZ"] = "UTC"
    time.tzset()
    with tempfile.TemporaryDirectory(prefix="elysium-chat-endurance-") as temp:
        result = asyncio.run(EnduranceRun(Path(temp)).run())
    files = ("worker.py", "chat_social_runtime.py", "chat_social_service.py", "chat_social_bridge.py",
             "chat_social_qq.py", "chat_social_model.py")
    result["executable_source_sha256"] = {name: hashlib.sha256((RUNTIME / name).read_bytes()).hexdigest() for name in files}
    result["source_commit"] = source_commit()
    text = json.dumps(result, sort_keys=True, indent=2)
    if args.output:
        with args.output.open("x", encoding="utf-8") as report:
            report.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
