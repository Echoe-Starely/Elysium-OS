import base64
import hashlib
import json
import itertools
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

FILES = Path(__file__).resolve().parents[1] / "platform/openwrt/package/elysiumd/files"
sys.path.insert(0, str(FILES))
from chat_social_runtime import (  # noqa: E402
    Activity,
    BilibiliAdapter,
    FRAME_RECLAIM_BATCH,
    MAX_RETRIES,
    MAX_SNAPSHOT_BYTES,
    OBSERVATION_BATCH,
    QuotaExceeded,
    SocialError,
    SocialRuntime,
    SocialStore,
    XAdapter,
    parse_qq_destination,
)


class FakeVault:
    def __init__(self):
        self.values = {}

    def seal(self, platform, account, value):
        self.values[(platform, account)] = dict(value)
        return ("sealed:" + platform + ":" + account).encode()

    def open(self, platform, account, value):
        return dict(self.values[(platform, account)])


class FakeBrowser:
    def __init__(self, snapshot):
        self.snapshot_value = snapshot
        self.material_value = None
        self.refresh_calls = 0
        self.fail_snapshot = False
        self.fail_action = False
        self.actions = []
        self.material_reads = []

    def login(self, platform, account):
        return {"sessionId": "session-1", "handle": account}

    def refresh(self, platform, account, session_id):
        self.refresh_calls += 1
        return {"sessionId": session_id}

    def snapshot(self, platform, account, session_id):
        if self.fail_snapshot:
            self.fail_snapshot = False
            raise RuntimeError("browser restarted")
        return self.snapshot_value

    def action(self, platform, account, session_id, name, payload):
        if self.fail_action:
            self.fail_action = False
            raise RuntimeError("browser action restarted")
        self.actions.append((platform, account, name, payload))
        return {"ok": True}

    def material(self, platform, account, session_id, item_id):
        self.material_reads.append(item_id)
        return self.material_value or {}


class FakeModel:
    def select(self, platform, items, interest):
        return [items[0].item_id]

    def summarize(self, platform, item, interest):
        return f"摘要：{item.text}"


class SocialRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.vault = FakeVault()
        self.store = SocialStore(self.db, self.vault)
        self.now = [1000]

    def tearDown(self):
        self.db.close()

    def test_qq_destination_contract_supports_private_and_group_targets(self):
        self.assertEqual(parse_qq_destination("qq:100"), ("private", "100"))
        self.assertEqual(parse_qq_destination("qq:group:30000"), ("group", "30000"))
        with self.assertRaises(SocialError):
            parse_qq_destination("https://example.invalid/target")

    def test_x_json_is_bounded_and_deduplicated(self):
        adapter = XAdapter()
        rows = adapter.parse({"payload": {"items": [
            {"id": "42", "author": "alice", "text": "hello", "url": "https://x.com/a/status/42"},
            {"id": "43", "author": "alice", "text": "fallback time", "publishedAt": "invalid"},
            {"id": "", "text": "ignored"},
        ]}, "observedAt": 9})
        self.assertEqual([item.item_id for item in rows], ["42", "43"])
        self.assertEqual(rows[1].published_at, 9)
        self.assertEqual(self.store.ingest("x", "alice", rows, 10), rows)
        self.assertEqual(self.store.ingest("x", "alice", rows, 11), [])

    def test_x_action_payload_distinguishes_repost_and_quote(self):
        item = Activity("x", "p1", "a", "https://x.com/a/status/p1", "", "正文", 1, {})
        self.assertNotIn("text", XAdapter().action_payload("repost", item)["item"])
        self.assertEqual(XAdapter().action_payload("quote", item, "补充")['item']["text"], "补充")
        with self.assertRaises(SocialError):
            XAdapter().action_payload("quote", item)

    def test_bilibili_mention_binds_main_uid_and_share_keeps_message(self):
        item = Activity("bilibili", "BV1", "a", "https://www.bilibili.com/video/BV1", "", "正文", 1, {})
        payload = BilibiliAdapter().action_payload("mention", item, "请看", "10086")
        self.assertEqual(payload["item"]["targetUid"], "10086")
        with self.assertRaises(SocialError):
            BilibiliAdapter().action_payload("mention", item, "请看")
        share = BilibiliAdapter().action_payload("share", item, "转发说明")
        self.assertEqual(share["item"]["message"], "转发说明")

    def test_x_html_and_bili_html_have_stable_ids(self):
        x = XAdapter().parse({"url": "https://x.com/home", "body": '<article data-social-id="p1" data-author="u"><span>hello</span></article>'})
        b = BilibiliAdapter().parse({"url": "https://www.bilibili.com/video/BV1", "body": '<article data-video-id="BV1" data-author="u"><h1>视频</h1></article>'})
        self.assertEqual((x[0].item_id, x[0].author, x[0].text), ("p1", "u", "hello"))
        self.assertEqual((b[0].item_id, b[0].author, b[0].text), ("BV1", "u", "视频"))

    def test_json_snapshot_size_is_bounded_before_item_parsing(self):
        with self.assertRaises(SocialError):
            XAdapter().parse({"payload": {"items": [{"id": "large", "text": "x" * MAX_SNAPSHOT_BYTES}]}})

    def test_invalid_unicode_is_rejected_at_persistence_boundaries(self):
        item = Activity("x", "surrogate", "a", "https://x.com/a/status/surrogate", "", "正文", 1,
                        {"bad": "\ud800"})
        with self.assertRaises(SocialError):
            self.store.ingest("x", "a", [item], 1)
        text_item = Activity("x", "surrogate-text", "a", "https://x.com/a/status/surrogate-text", "", "\ud800", 1, {})
        self.assertEqual(self.store.ingest("x", "a", [text_item], 1)[0].text, "\ud800")
        self.assertEqual(self.store.item("x", "a", "surrogate-text").text, "")
        with self.assertRaises(SocialError):
            XAdapter().parse({"payload": {"items": [{"id": "bad", "text": "\ud800"}]}})

    def test_outbox_survives_restart_and_retries_with_backoff(self):
        item = Activity("x", "1", "a", "https://x.com/a/status/1", "", "text", 1, {})
        self.store.save_account("x", "a", "a", {"sessionId": "session-1"}, now=1)
        self.store.ingest("x", "a", [item], 1)
        self.store.enqueue("x", "a", "1", "qq:100", 1)
        calls = []

        def deliver(destination, platform, activity):
            calls.append((destination, platform, activity.item_id))
            if len(calls) == 1:
                raise RuntimeError("temporary")
            return {"ok": True, "messageId": "qq-1"}

        runtime = SocialRuntime(self.store, FakeBrowser({"items": []}), deliver, lambda: self.now[0])
        self.assertEqual(runtime.deliver_due(), 0)
        self.assertEqual(self.store.due(1000), [])
        self.assertEqual(self.store.due(1002)[0]["attempts"], 1)
        self.now[0] = 1002
        self.assertEqual(runtime.deliver_due(), 1)
        self.assertEqual(self.store.db.execute("SELECT status FROM social_outbox").fetchone()[0], "delivered")

    def test_async_delivery_bridge_accepts_confirmed_qq_receipt(self):
        item = Activity("x", "async-1", "a", "https://x.com/a/status/async-1", "", "text", 1, {})
        self.store.save_account("x", "a", "a", {"sessionId": "session-1"}, now=1)
        self.store.ingest("x", "a", [item], 1)
        self.store.enqueue("x", "a", "async-1", "qq:100", 1)

        class ImmediateReceipt:
            def __await__(self):
                if False:
                    yield None
                return {"ok": True, "messageId": "qq-async-1"}

        def deliver(destination, platform, activity):
            return ImmediateReceipt()

        runtime = SocialRuntime(self.store, FakeBrowser({"items": []}), deliver, lambda: self.now[0])
        pending = runtime.deliver_due_async()
        with self.assertRaises(StopIteration) as finished:
            pending.send(None)
        self.assertEqual(finished.exception.value, 1)
        self.assertEqual(self.store.db.execute("SELECT status FROM social_outbox").fetchone()[0], "delivered")

    def test_async_scheduler_uses_async_delivery_path(self):
        item = Activity("x", "async-job", "a", "https://x.com/a/status/async-job", "", "text", 1, {})
        self.store.save_account("x", "a", "a", {"sessionId": "session-1"}, now=1)
        self.store.ingest("x", "a", [item], 1)
        self.store.enqueue("x", "a", "async-job", "qq:100", 1)
        self.store.schedule("x", "a", "deliver", {"limit": 1}, 1,
                            "fedcba9876543210fedcba9876543210")

        class ImmediateReceipt:
            def __await__(self):
                if False:
                    yield None
                return {"ok": True, "messageId": "qq-scheduled"}

        runtime = SocialRuntime(self.store, FakeBrowser({"items": []}),
                                lambda *_: None, lambda: self.now[0])
        runtime.deliver = lambda *_: ImmediateReceipt()
        pending = runtime.run_once_async()
        with self.assertRaises(StopIteration) as finished:
            pending.send(None)
        self.assertEqual(finished.exception.value, {"completed": 1, "failed": 0})
        self.assertEqual(self.store.db.execute("SELECT status FROM social_outbox").fetchone()[0], "delivered")

    def test_delivery_key_is_stable_for_restart_idempotency(self):
        item = Activity("x", "key-1", "a", "https://x.com/a/status/key-1", "", "text", 1, {})
        self.store.save_account("x", "a", "a", {"sessionId": "session-1"}, now=1)
        self.store.ingest("x", "a", [item], 1)
        self.store.enqueue("x", "a", "key-1", "qq:100", 1)
        keys = []

        def deliver_with_key(key, destination, platform, activity):
            keys.append((key, destination, platform, activity.item_id))
            return {"ok": True, "messageId": "qq-key"}

        runtime = SocialRuntime(self.store, FakeBrowser({"items": []}), lambda *_: None,
                                lambda: self.now[0], deliver_with_key)
        self.assertEqual(runtime.deliver_due(), 1)
        self.assertEqual(len(keys[0][0]), 64)
        self.assertEqual(keys[0][0], runtime.delivery_id({"platform": "x", "accountId": "a", "itemId": "key-1", "destination": "qq:100"}))

    def test_observe_uses_saved_session_and_enqueues_only_fresh_items(self):
        self.store.save_account("bilibili", "u1", "u", {"sessionId": "s"}, now=1)
        browser = FakeBrowser({"items": [{"bvid": "BV1", "title": "猫", "description": "猫咪"}]})
        runtime = SocialRuntime(self.store, browser, lambda *_: None, lambda: self.now[0])
        first = runtime.observe("bilibili", "u1", "qq:100")
        second = runtime.observe("bilibili", "u1", "qq:100")
        self.assertEqual([item.item_id for item in first], ["BV1"])
        self.assertEqual(second, [])
        self.assertEqual(len(self.store.due(1000)), 1)

    def test_discover_is_bounded_and_debrief_reads_material_before_summary(self):
        self.store.save_account("bilibili", "u1", "u", {"sessionId": "s"}, now=1)
        browser = FakeBrowser({"items": [{"bvid": "BV-debrief", "title": "视频", "description": "说明"}]})
        browser.material_value = {
            "subtitles": [{"start": 1, "end": 2, "content": "字幕"}],
            "comments": [{"rpid": "c1", "user": {"uname": "评论者"}, "content": "热评", "like": 3}],
        }
        item = Activity("bilibili", "BV-debrief", "作者", "https://www.bilibili.com/video/BV-debrief",
                        "视频", "说明", 1, {})
        self.store.ingest("bilibili", "u1", [item], 1)

        class MaterialModel(FakeModel):
            def summarize(self, platform, item, interest):
                self.seen = item.payload["material"]
                return "看过字幕和评论"

        model = MaterialModel()
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        self.assertEqual(runtime.discover("bilibili", "u1")[0].item_id, "BV-debrief")
        debriefed = runtime.debrief("bilibili", "u1", "BV-debrief", "主题", model)
        self.assertEqual(debriefed.payload["summary"], "看过字幕和评论")
        self.assertEqual(model.seen["subtitles"][0]["text"], "字幕")
        self.assertEqual(model.seen["comments"][0]["author"], "评论者")

    def test_observe_filters_and_summarizes_selected_items_atomically(self):
        self.store.save_account("x", "u1", "u", {"sessionId": "s"}, now=1)
        browser = FakeBrowser({"items": [
            {"id": "x1", "author": "a", "text": "选中", "url": "https://x.com/a/status/x1"},
            {"id": "x2", "author": "b", "text": "跳过", "url": "https://x.com/b/status/x2"},
        ]})
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True, "messageId": "qq"}, lambda: self.now[0])
        fresh = runtime.observe("x", "u1", "qq:100", "猫咪", FakeModel())
        self.assertEqual([item.item_id for item in fresh], ["x1", "x2"])
        self.assertEqual(len(self.store.due(1000)), 1)
        payload = self.store.db.execute("SELECT payload FROM social_items WHERE item_id='x1'").fetchone()[0]
        self.assertEqual(json.loads(payload)["summary"], "摘要：选中")

    def test_disappearing_feed_survives_selection_failure_and_database_reopen(self):
        browser = FakeBrowser({"items": [{"id": "old", "text": "上一页"}]})
        calls = []

        class Model(FakeModel):
            def select(self, platform, items, interest):
                calls.append([item.item_id for item in items])
                if len(calls) == 1:
                    raise RuntimeError("offline")
                return calls[-1]

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "social.sqlite"
            db = sqlite3.connect(path)
            try:
                store = SocialStore(db, self.vault)
                store.save_account("x", "a", "a", {"sessionId": "s"}, now=1)
                runtime = SocialRuntime(store, browser, None, lambda: self.now[0])
                with self.assertRaises(SocialError) as failure:
                    runtime.observe("x", "a", "qq:100", model=Model())
                self.assertEqual(failure.exception.code, "model_selection")
                self.assertEqual(store.item("x", "a", "old").text, "上一页")
            finally:
                db.close()
            db = sqlite3.connect(path)
            try:
                store = SocialStore(db, self.vault)
                runtime = SocialRuntime(store, browser, None, lambda: self.now[0])
                browser.snapshot_value = {"items": [{"id": "new", "text": "下一页"}]}
                self.now[0] += 2
                runtime.observe("x", "a", "qq:100", model=Model())
                self.assertEqual(set(calls[1]), {"old", "new"})
                self.assertEqual({r["itemId"] for r in store.due(self.now[0])}, {"old", "new"})
                self.assertEqual(db.execute("SELECT count(*) FROM social_candidates").fetchone()[0], 0)
            finally:
                db.close()

    def test_chosen_progress_survives_later_summary_failure_without_duplicate_public_jobs(self):
        self.store.save_account("bilibili", "a", "a", {"sessionId": "s"}, now=1)
        browser = FakeBrowser({"items": [{"bvid": key, "title": key} for key in ("BV1", "BV2", "BV3", "BVskip")]})
        browser.material_value = {"subtitles": [{"start": 2, "text": "已有字幕"}]}
        calls, summaries = [], []
        plan = {"action": "comment", "quota": 3, "mainUid": ""}

        class Model(FakeModel):
            def select(self, platform, items, interest):
                calls.append([item.item_id for item in items])
                return [key for key in calls[-1] if key != "BVskip"]

            def summarize(self, platform, item, interest):
                summaries.append(item.item_id)
                if item.item_id == "BV2" and summaries.count("BV2") == 1:
                    raise RuntimeError("temporary model outage")
                return item.item_id

        runtime = SocialRuntime(self.store, browser, None, lambda: self.now[0])
        with self.assertRaises(SocialError) as failure:
            runtime.observe("bilibili", "a", "qq:100", model=Model(), public_action=plan)
        self.assertEqual(failure.exception.code, "model_summary")
        self.assertEqual({r["itemId"] for r in self.store.due(self.now[0])}, {"BV1", "BV3"})
        browser.snapshot_value = {"items": []}
        runtime = SocialRuntime(SocialStore(self.db, self.vault), browser, None, lambda: self.now[0])
        self.now[0] += 2
        runtime.observe("bilibili", "a", "qq:100", model=Model(), public_action=plan)
        runtime.observe("bilibili", "a", "qq:100", model=Model(), public_action=plan)
        self.assertEqual(calls, [["BV1", "BV2", "BV3", "BVskip"]])
        self.assertEqual(summaries, ["BV1", "BV2", "BV3", "BV2"])
        jobs = [json.loads(row[0])["itemId"] for row in self.db.execute("SELECT payload FROM social_jobs WHERE kind='auto_action'")]
        self.assertCountEqual(jobs, ["BV1", "BV2", "BV3"])
        self.assertEqual(self.db.execute("SELECT item_id FROM social_skipped").fetchall(), [("BVskip",)])
        self.assertEqual(self.db.execute("SELECT count(*) FROM social_outbox").fetchone()[0], 3)

    def test_unavailable_video_backlog_shares_bounded_work_with_new_feed(self):
        self.store.save_account("bilibili", "a", "a", {"sessionId": "s"}, now=1)
        browser = FakeBrowser({"items": [{"bvid": "BVold" + str(i), "title": "待补字幕"} for i in range(OBSERVATION_BATCH)]})
        runtime = SocialRuntime(self.store, browser, None, lambda: self.now[0])
        batches = []

        class Model(FakeModel):
            def select(self, platform, items, interest):
                ids = [item.item_id for item in items]
                batches.append(ids)
                return ids

        runtime.observe("bilibili", "a", "qq:100", model=Model())
        self.assertEqual(len(browser.material_reads), OBSERVATION_BATCH)
        browser.snapshot_value = {"items": [{"bvid": "BVnew" + str(i), "title": "已有字幕",
                                            "subtitles": [{"lan": "zh-CN", "cues": [{"start": 0, "end": 1, "text": "字幕"}]}]}
                                           for i in range(OBSERVATION_BATCH)]}
        self.now[0] += 60
        runtime.observe("bilibili", "a", "qq:100", model=Model())
        self.assertEqual(len(batches[1]), OBSERVATION_BATCH // 2)
        self.assertEqual(len(browser.material_reads) - OBSERVATION_BATCH + len(batches[1]), OBSERVATION_BATCH)
        self.assertEqual(len(self.store.due(self.now[0], 100)), len(batches[1]))
        browser.snapshot_value = {"items": []}
        runtime.observe("bilibili", "a", "qq:100", model=Model())
        self.assertEqual(len(self.store.due(self.now[0], 100)), OBSERVATION_BATCH)
        self.assertEqual(len(sum(batches, [])), 2 * OBSERVATION_BATCH)

    def test_selected_video_detail_retries_after_it_leaves_feed(self):
        self.store.save_account("bilibili", "a", "a", {"sessionId": "s"}, now=1)
        browser = FakeBrowser({"items": [{"bvid": "BVlate", "title": "编辑中的字幕"}]})
        selected = []

        class Model(FakeModel):
            def select(self, platform, items, interest):
                selected.extend(item.item_id for item in items)
                return selected

        runtime = SocialRuntime(self.store, browser, None, lambda: self.now[0])
        runtime.observe("bilibili", "a", "qq:100", model=Model())
        browser.snapshot_value = {"items": []}
        browser.material_value = {"subtitles": [{"start": 0, "text": "已完成的字幕"}]}
        runtime.observe("bilibili", "a", "qq:100", model=Model())
        self.assertEqual(browser.material_reads, ["BVlate"])
        self.now[0] += 60
        runtime.observe("bilibili", "a", "qq:100", model=Model())
        self.assertEqual(selected, ["BVlate"])
        self.assertEqual(browser.material_reads, ["BVlate", "BVlate"])
        self.assertEqual(self.store.due(self.now[0])[0]["itemId"], "BVlate")

    def test_missing_material_retry_preserves_quota_for_next_model_call(self):
        self.store.save_account("bilibili", "a", "a", {"sessionId": "s"}, now=1)
        browser = FakeBrowser({"items": [{"bvid": "BVlate", "title": "暂无字幕"}]})
        runtime = SocialRuntime(self.store, browser, None, lambda: self.now[0])
        runtime.observe("bilibili", "a", "qq:100", model=FakeModel(), model_reservation=(2, "first"))
        self.assertEqual(self.store.quota("bilibili", "a", "model", self.now[0])["used"], 1)
        self.now[0] += 60
        browser.snapshot_value = {"items": []}
        runtime.observe("bilibili", "a", "qq:100", model=FakeModel(), model_reservation=(2, "no-evidence"))
        self.assertEqual(self.store.quota("bilibili", "a", "model", self.now[0])["used"], 1)
        self.now[0] += 60
        browser.material_value = {"subtitles": [{"start": 0, "text": "现有字幕"}]}
        runtime.observe("bilibili", "a", "qq:100", model=FakeModel(), model_reservation=(2, "summarize"))
        self.assertEqual(self.store.quota("bilibili", "a", "model", self.now[0])["used"], 2)
        self.assertEqual(self.store.due(self.now[0])[0]["itemId"], "BVlate")

    def test_feed_and_detail_outage_can_finish_saved_x_post_without_inventing_thread(self):
        self.store.save_account("x", "a", "a", {"sessionId": "s"}, now=1)
        browser = FakeBrowser({"items": [{"id": "p1", "author": "alice", "url": "https://x.com/alice/status/1",
                                         "text": "有出处的原帖正文", "quoted": {"id": "q1", "text": "引用的原文"}}]})
        evidence = []

        class Model(FakeModel):
            def summarize(self, platform, item, interest):
                evidence.append(item.payload["material"])
                if len(evidence) == 1:
                    raise RuntimeError("temporary")
                return "原帖与引用"

        def unavailable(*args):
            raise TimeoutError("browser unavailable")

        runtime = SocialRuntime(self.store, browser, None, lambda: self.now[0])
        with self.assertRaises(SocialError):
            runtime.observe("x", "a", "qq:100", model=Model())
        browser.snapshot = unavailable
        browser.material = unavailable
        self.now[0] += 2
        with self.assertRaises(SocialError) as outage:
            runtime.observe("x", "a", "qq:100", model=Model())
        self.assertEqual(outage.exception.code, "browser_unavailable")
        self.assertEqual(evidence[-1]["sourceScope"], "saved_feed")
        self.assertEqual([post["id"] for post in evidence[-1]["thread"]], ["p1"])
        self.assertEqual(evidence[-1]["quoted"]["text"], "引用的原文")
        self.assertEqual(self.store.due(self.now[0])[0]["itemId"], "p1")
        with self.assertRaises(SocialError) as empty:
            runtime.observe("x", "a", "qq:100", model=Model())
        self.assertEqual(empty.exception.code, "browser_unavailable")
        self.assertEqual(len(evidence), 2)

    def test_cached_x_post_never_masks_logout_or_revocation(self):
        self.store.save_account("x", "a", "a", {"sessionId": "s"}, now=1)
        browser = FakeBrowser({"items": [{"id": "p1", "author": "alice", "text": "已有正文", "url": "https://x.com/alice/status/1"}]})
        runtime = SocialRuntime(self.store, browser, None, lambda: self.now[0])
        initial = browser.snapshot
        model = FakeModel()
        model.summarize = lambda *_: ""
        with self.assertRaises(SocialError):
            runtime.observe("x", "a", "qq:100", model=model)
        self.now[0] += 2
        for code in ("login_required", "session_changed"):
            def denied(*args):
                raise SocialError(code, "authorization changed")
            browser.snapshot = denied
            with self.assertRaises(SocialError) as failure:
                runtime.observe("x", "a", "qq:100", model=FakeModel())
            self.assertEqual(failure.exception.code, code)
            browser.snapshot, browser.material = initial, denied
            with self.assertRaises(SocialError) as failure:
                runtime.observe("x", "a", "qq:100", model=FakeModel())
            self.assertEqual(failure.exception.code, code)
        self.assertEqual(browser.refresh_calls, 0)
        self.assertEqual(self.store.due(self.now[0]), [])

    def test_model_selection_is_bounded_before_intersection(self):
        self.store.save_account("x", "u1", "u", {"sessionId": "s"}, now=1)
        browser = FakeBrowser({"items": [{"id": "x1", "author": "a", "text": "内容"}]})

        class UnboundedModel(FakeModel):
            def select(self, platform, items, interest):
                return (f"candidate-{index}" for index in itertools.count())

        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        fresh = runtime.observe("x", "u1", "qq:100", model=UnboundedModel())
        self.assertEqual([item.item_id for item in fresh], ["x1"])
        self.assertEqual(len(self.store.due(1000)), 0)

    def test_model_selection_stops_after_bounded_generator_reads(self):
        self.store.save_account("x", "u1", "u", {"sessionId": "s"}, now=1)
        browser = FakeBrowser({"items": [{"id": "x1", "author": "a", "text": "内容"}]})
        reads = []

        class DuplicateModel(FakeModel):
            def select(self, platform, items, interest):
                while True:
                    reads.append(1)
                    yield "x1"

        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        runtime.observe("x", "u1", "qq:100", model=DuplicateModel())
        self.assertEqual(len(reads), 100)

    def test_observe_keeps_bilibili_material_bounded_for_model_input(self):
        self.store.save_account("bilibili", "u1", "u", {"sessionId": "s"}, now=1)
        browser = FakeBrowser({"items": [{
            "bvid": "BV2", "title": "视频", "description": "说明", "author": "作者",
            "subtitles": [{"lan": "zh-CN", "cues": [{"start": 1, "end": 2, "text": "字幕"}]}],
            "frames": [{"time": 3, "url": "https://cdn.invalid/frame.jpg", "caption": "画面"}],
        }]})
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        runtime.observe("bilibili", "u1", "qq:100", "主题", FakeModel())
        payload = json.loads(self.store.db.execute("SELECT payload FROM social_items WHERE item_id='BV2'").fetchone()[0])
        self.assertEqual(payload["material"]["subtitles"][0]["text"], "字幕")
        self.assertEqual(payload["material"]["frames"][0]["description"], "画面")

    def test_bilibili_material_keeps_bounded_comment_evidence(self):
        self.store.save_account("bilibili", "u1", "u", {"sessionId": "s"}, now=1)
        item = Activity("bilibili", "BV-comments", "creator", "https://www.bilibili.com/video/BV-comments",
                        "标题", "内容", 1, {})
        self.store.ingest("bilibili", "u1", [item], 1)
        browser = FakeBrowser({"items": []})
        browser.material_value = {"comments": [
            {"rpid": str(index), "user": {"uname": "用户"}, "content": f"评论{index}", "like": index}
            for index in range(100)
        ]}
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        material = runtime.read_material("bilibili", "u1", "BV-comments")
        self.assertEqual(len(material["comments"]), 48)
        self.assertEqual(material["comments"][0]["author"], "用户")

    def test_repeated_poll_preserves_summary_and_consumes_no_more_model_quota(self):
        self.store.save_account("x", "a", "a", {"sessionId": "s"}, now=1)
        browser = FakeBrowser({"items": [{"id": "x1", "text": "转发动态"}, {"id": "x2", "text": "其他"}]})
        browser.material_value = {"thread": [{"id": "r1", "text": "回复"}],
                                  "reposted": {"id": "p1", "author": "原作者", "text": "原帖"}}
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        calls = []

        class Model(FakeModel):
            def select(self, platform, items, interest):
                calls.append([item.item_id for item in items])
                return ["x1"] if any(item.item_id == "x1" for item in items) else []

            def summarize(self, platform, item, interest):
                material = item.payload["material"]
                return material["reposted"]["text"] + material["thread"][-1]["text"]

        model = Model()
        runtime.observe("x", "a", "qq:100", model=model)
        runtime.observe("x", "a", "qq:100", model=model)
        self.assertEqual(calls, [["x1", "x2"]])
        runtime.observe("x", "a", "qq:100", "新的兴趣", model)
        self.assertEqual(runtime.deliver_due(), 1)
        browser.snapshot_value = {"items": [{"id": "x1", "text": "标题变更"}]}
        self.store.schedule("x", "a", "observe", {"destination": "qq:100"}, 1)
        self.assertEqual(runtime.run_once(model), {"completed": 1, "failed": 0})
        self.assertEqual(self.store.quota("x", "a", "model", self.now[0])["used"], 0)
        self.assertEqual(calls, [["x1", "x2"], ["x2"]])
        self.assertEqual(browser.material_reads, ["x1"])
        self.assertEqual(self.store.item("x", "a", "x1").payload["summary"], "原帖回复")

    def test_selected_video_needs_actual_subtitles_or_frame_before_enqueue(self):
        self.store.save_account("bilibili", "a", "a", {"sessionId": "s"}, now=1)
        browser = FakeBrowser({"items": [{"bvid": "BV1", "title": "只有标题"}]})
        browser.material_value = {"comments": [{"text": "热评"}], "frames": [{"url": "https://example.invalid/poster.jpg"}]}
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        self.store.schedule("bilibili", "a", "observe", {"destination": "qq:100", "quota": 3, "intervalSeconds": 60}, 1)
        self.assertEqual(runtime.run_once(FakeModel())["completed"], 1)
        self.assertFalse(self.store.due(self.now[0]))
        self.now[0] += 60
        browser.material_value = {"subtitles": [{"start": 1, "content": "新的字幕"}]}
        self.assertEqual(runtime.run_once(FakeModel())["completed"], 1)
        self.assertEqual(self.store.due(self.now[0])[0]["itemId"], "BV1")
        self.assertEqual(self.store.item("bilibili", "a", "BV1").payload["material"]["subtitles"][0]["text"], "新的字幕")

    def test_quota_wait_survives_midnight_without_consuming_retry_budget(self):
        self.now[0] = 86_398
        browser = FakeBrowser({"items": []})
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        self.store.save_account("x", "a", "a", {"sessionId": "s"}, now=1)
        self.store.ingest("x", "a", [Activity("x", "p1", "a", "", "", "正文", 1, {})], 1)
        self.store.reserve_quota("x", "a", "action", 1, self.now[0])
        job_id = self.store.schedule("x", "a", "action", {"itemId": "p1", "action": "like", "intervalSeconds": 60}, 1)
        self.db.execute("UPDATE social_jobs SET attempts=7 WHERE id=?", (job_id,))
        runtime.run_once()
        due = self.store.due_jobs(86_400)[0]
        self.assertEqual((due["attempts"], due["nextAt"], due["lastError"]), (7, 86_400, "quota_exceeded"))
        self.assertFalse(browser.actions)
        self.now[0] = 86_400
        self.assertEqual(runtime.run_once()["completed"], 1)
        self.assertEqual(self.store.due_jobs(86_460)[0]["attempts"], 0)
        self.assertEqual(len(browser.actions), 1)

    def test_material_refreshes_browser_session_once_after_failure(self):
        self.store.save_account("x", "a", "a", {"sessionId": "s"}, now=1)
        item = Activity("x", "material-recovery", "creator",
                        "https://x.com/creator/status/material-recovery", "标题", "正文", 1, {})
        self.store.ingest("x", "a", [item], 1)

        class RecoveringBrowser(FakeBrowser):
            def __init__(self):
                super().__init__({"items": []})
                self.failed = True
                self.material_calls = 0

            def material(self, platform, account, session_id, item_id):
                self.material_calls += 1
                if self.failed:
                    self.failed = False
                    raise RuntimeError("browser worker restarted")
                return {"thread": [{"id": "reply-material", "text": "正文证据"}]}

        browser = RecoveringBrowser()
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        material = runtime.read_material("x", "a", item.item_id)
        self.assertEqual(material["thread"][-1]["text"], "正文证据")
        self.assertEqual(browser.refresh_calls, 1)
        self.assertEqual(browser.material_calls, 2)

    def test_large_bilibili_material_within_material_cap_is_persisted(self):
        self.store.save_account("bilibili", "u1", "u", {"sessionId": "s"}, now=1)
        cues = [{"start": index, "end": index + 1, "text": "字幕" * 500} for index in range(800)]
        browser = FakeBrowser({"items": [{
            "bvid": "BV-large", "title": "长视频", "description": "说明",
            "subtitles": [{"lan": "zh-CN", "cues": cues}],
        }]})
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        runtime.observe("bilibili", "u1", "qq:100", model=FakeModel())
        payload = json.loads(self.store.db.execute("SELECT payload FROM social_items WHERE item_id='BV-large'").fetchone()[0])
        self.assertEqual(len(payload["material"]["subtitles"]), 800)

    def test_selected_existing_item_can_reenter_the_outbox(self):
        self.store.save_account("x", "u1", "u", {"sessionId": "s"}, now=1)
        item = Activity("x", "x1", "a", "https://x.com/a/status/x1", "", "旧内容", 1, {})
        self.store.ingest("x", "u1", [item], 1)
        browser = FakeBrowser({"items": [{"id": "x1", "author": "a", "text": "旧内容"}]})
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        self.assertEqual([row.item_id for row in runtime.observe("x", "u1", "qq:100", model=FakeModel())], [])
        self.assertEqual(len(self.store.due(1000)), 1)
        stored = json.loads(self.store.db.execute("SELECT payload FROM social_items WHERE item_id='x1'").fetchone()[0])
        self.assertEqual(stored["summary"], "摘要：旧内容")

    def test_observe_refreshes_browser_once_after_snapshot_failure(self):
        self.store.save_account("x", "u1", "u", {"sessionId": "s"}, now=1)
        browser = FakeBrowser({"items": [{"id": "x1", "text": "恢复", "author": "a"}]})
        browser.fail_snapshot = True
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True, "messageId": "qq"}, lambda: self.now[0])
        self.assertEqual([item.item_id for item in runtime.observe("x", "u1", "qq:100")], ["x1"])
        self.assertEqual(browser.refresh_calls, 1)

    def test_recover_requeues_interrupted_delivery(self):
        self.db.execute("UPDATE social_outbox SET status='sending'") if False else None
        item = Activity("x", "1", "a", "https://x.com/a/status/1", "", "text", 1, {})
        self.store.save_account("x", "a", "a", {"sessionId": "s"}, now=1)
        self.store.ingest("x", "a", [item], 1)
        self.store.enqueue("x", "a", "1", "qq:100", 1)
        self.db.execute("UPDATE social_outbox SET status='sending'")
        self.db.commit()
        self.assertEqual(self.store.recover(20), 1)
        self.assertEqual(self.store.due(20)[0]["status"], "queued")

    def test_quota_is_atomic_and_feedback_cancels_pending_delivery(self):
        self.store.set_quota("x", "a", "model", 1, 1000)
        self.assertEqual(self.store.reserve_quota("x", "a", "model", 1, 1000), 1)
        with self.assertRaises(QuotaExceeded):
            self.store.reserve_quota("x", "a", "model", 1, 1000)
        item = Activity("x", "1", "a", "https://x.com/a/status/1", "", "text", 1, {})
        self.store.ingest_and_enqueue("x", "a", [item], {"1"}, "qq:100", 1)
        self.store.record_feedback("x", "a", "1", "qq:100", "rejected", "不感兴趣", 2)
        self.assertEqual(self.store.db.execute("SELECT status FROM social_outbox").fetchone()[0], "cancelled")

    def test_job_quota_reservation_is_idempotent_across_retries(self):
        self.store.set_quota("x", "a", "model", 2, 1000)
        self.assertEqual(self.store.reserve_quota("x", "a", "model", 1, 1000, "job:1:model"), 1)
        self.assertEqual(self.store.reserve_quota("x", "a", "model", 1, 1000, "job:1:model"), 1)
        self.assertEqual(self.store.quota("x", "a", "model", 1000), {"used": 1, "quota": 2})
        self.assertEqual(self.store.reserve_quota("x", "a", "model", 1, 86_401, "job:1:model"), 1)
        self.assertEqual(self.store.quota("x", "a", "model", 86_401), {"used": 0, "quota": 0})

    def test_action_refreshes_browser_once_after_session_failure(self):
        self.store.save_account("x", "a", "a", {"sessionId": "s"}, now=1)
        item = Activity("x", "p1", "a", "https://x.com/a/status/p1", "", "内容", 1, {})
        browser = FakeBrowser({"items": []})
        browser.fail_action = True
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        self.assertEqual(runtime.action("x", "a", item, "like")["ok"], True)
        self.assertEqual(browser.refresh_calls, 1)

    def test_authorized_bili_publication_survives_multiday_predispatch_disconnect(self):
        browser = FakeBrowser({"items": []})
        runtime = SocialRuntime(self.store, browser, lambda *args: True, lambda: self.now[0])
        runtime.login("bilibili", "a")
        video = Activity("bilibili", "BV1", "author", "", "video", "source", 1, {})
        self.store.ingest("bilibili", "a", [video], 1)
        request = self.store.schedule("bilibili", "a", "action",
                                      {"itemId": "BV1", "action": "comment", "text": "草稿", "quota": 2}, 1)
        submit_keys = []
        def offline(platform, account, session, name, payload):
            submit_keys.append(payload["requestId"])
            raise SocialError("browser_unavailable", "before dispatch")
        browser.action = offline
        for attempt in range(1, MAX_RETRIES + 4):
            runtime.run_once()
            state, attempts, next_at = self.db.execute("SELECT status,attempts,next_at FROM social_jobs WHERE id=?", (request,)).fetchone()
            self.assertEqual((state, attempts), ("queued", attempt))
            self.assertTrue(self.now[0] < next_at <= self.now[0] + 3600)
            self.now[0] += 86_400
            if attempt == MAX_RETRIES:
                runtime = SocialRuntime(self.store, browser, lambda *args: True, lambda: self.now[0])
        browser.action = lambda p,a,s,n,data: {"ok": True, "platformId": "45", "requestId": data["requestId"]}
        self.assertEqual(runtime.run_once()["completed"], 1)
        self.assertEqual(len(set(submit_keys)), 1)
        self.assertEqual(self.db.execute("SELECT status,json_extract(payload,'$.platformId') FROM social_jobs").fetchone(), ("done", "45"))

    def test_invalid_or_rejected_publication_remains_terminal_during_receipt_lookup(self):
        self.store.save_account("bilibili", "a", "a", {"sessionId":"s"}, now=1)
        for error in ("action_invalid", "publication_conflict", "publication_rejected"):
            ident = self.store.schedule("bilibili", "a", "action",
                                        {"action":"comment", "itemId":"BV1", "text":"草稿", "reconcileOnly":True}, 1)
            job, = self.store.claim_due_jobs(self.now[0])
            self.store.finish_job(job, False, error, self.now[0])
            row = self.db.execute("SELECT status,last_error FROM social_jobs WHERE id=?", (ident,)).fetchone()
            self.assertEqual(row, ("failed", error))

    def test_action_rejects_an_activity_from_another_platform(self):
        self.store.save_account("x", "a", "a", {"sessionId": "s"}, now=1)
        item = Activity("bilibili", "BV1", "a", "https://www.bilibili.com/video/BV1", "", "内容", 1, {})
        runtime = SocialRuntime(self.store, FakeBrowser({"items": []}), lambda *_: {"ok": True}, lambda: self.now[0])
        with self.assertRaises(SocialError):
            runtime.action("x", "a", item, "like")

    def test_invalid_quota_destination_and_job_payload_fail_closed(self):
        with self.assertRaises(SocialError):
            self.store.reserve_quota("x", "a", "model", -1, 1000)
        with self.assertRaises(SocialError):
            self.store.enqueue("x", "a", "missing", "qq:100\n", 1)
        with self.assertRaises(SocialError):
            self.store.enqueue("x", "a", "missing", "qq:100", 1)
        with self.assertRaises(SocialError):
            self.store.schedule("x", "a", "observe", {"bad": {1, 2}}, 1)
        with self.assertRaises(SocialError):
            self.store.schedule("x", "a", "observe", {}, "invalid")
        with self.assertRaises(SocialError):
            self.store.ingest("x", "a", [Activity("x", "bad", "a", "", "", "", 1, {"bad": {1}})], 1)

    def test_scheduled_observation_retries_after_restart(self):
        self.store.save_account("x", "a", "a", {"sessionId": "s"}, now=1)
        job_id = self.store.schedule("x", "a", "observe", {"destination": "qq:100"}, 1,
                                     "0123456789abcdef0123456789abcdef")
        claimed = self.store.claim_due_jobs(1)
        self.assertEqual(claimed[0]["id"], job_id)
        self.assertEqual(self.store.recover_jobs(2), 1)
        self.assertEqual(self.store.due_jobs(2)[0]["status"], "queued")

    def test_reschedule_rejects_out_of_range_time(self):
        job_id = self.store.schedule("x", "a", "observe", {}, 1,
                                     "00112233445566778899aabbccddeeff")
        self.store.claim_due_jobs(1)
        with self.assertRaises(SocialError):
            self.store.reschedule_job({"id": job_id}, 4_102_444_801)

    def test_scheduler_runs_confirmed_bilibili_action_with_quota(self):
        self.store.save_account("bilibili", "a", "a", {"sessionId": "s"}, now=1)
        item = Activity("bilibili", "BV1", "creator", "https://www.bilibili.com/video/BV1", "标题", "内容", 1, {})
        self.store.ingest("bilibili", "a", [item], 1)
        self.store.schedule("bilibili", "a", "action",
                            {"itemId": "BV1", "action": "mention", "mainUid": "100", "text": "@主号 值得看看"}, 1,
                            "abcdefabcdefabcdefabcdefabcdefab")
        browser = FakeBrowser({"items": []})
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True, "messageId": "qq"}, lambda: self.now[0])
        self.assertEqual(runtime.run_once(), {"completed": 1, "failed": 0})
        self.assertEqual(browser.actions[0][2], "mention")
        self.assertIn("requestId", browser.actions[0][3])
        self.assertEqual(self.store.quota("bilibili", "a", "action", 1000), {"used": 1, "quota": 1})

    def test_scheduler_debrief_reads_material_before_enqueuing(self):
        self.store.save_account("bilibili", "a", "a", {"sessionId": "s"}, now=1)
        item = Activity("bilibili", "BV-debrief-job", "creator",
                        "https://www.bilibili.com/video/BV-debrief-job", "标题", "内容", 1, {})
        self.store.ingest("bilibili", "a", [item], 1)
        self.store.set_quota("bilibili", "a", "model", 1, 1000)
        self.store.schedule("bilibili", "a", "debrief",
                            {"itemId": item.item_id, "destination": "qq:100", "interest": "主题"}, 1,
                            "debbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        browser = FakeBrowser({"items": []})
        browser.material_value = {"subtitles": [{"start": 1, "end": 2, "content": "字幕证据"}]}

        class MaterialModel(FakeModel):
            def summarize(self, platform, item, interest):
                self.material = item.payload["material"]
                return "已读取字幕"

        model = MaterialModel()
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        self.assertEqual(runtime.run_once(model), {"completed": 1, "failed": 0})
        self.assertEqual(model.material["subtitles"][0]["text"], "字幕证据")
        self.assertEqual(len(self.store.due(1000)), 1)
        self.assertEqual(self.store.quota("bilibili", "a", "model", 1000), {"used": 1, "quota": 1})

    def test_action_retry_keeps_execution_request_id_and_quota(self):
        self.store.save_account("x", "a", "a", {"sessionId": "s"}, now=1)
        item = Activity("x", "retry-action", "a", "https://x.com/a/status/retry-action", "", "内容", 1, {})
        self.store.ingest("x", "a", [item], 1)
        self.store.set_quota("x", "a", "action", 1, 1000)
        self.store.schedule("x", "a", "action", {"itemId": item.item_id, "action": "like"}, 1,
                            "fedfedfedfedfedfedfedfedfedfedfe")

        class LostReceiptBrowser(FakeBrowser):
            def __init__(self):
                super().__init__({"items": []})
                self.action_calls = 0

            def action(self, platform, account, session_id, name, payload):
                self.action_calls += 1
                self.actions.append((platform, account, name, payload))
                if self.action_calls <= 2:
                    raise RuntimeError("response lost after platform accepted request")
                return {"ok": True}

        browser = LostReceiptBrowser()
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        self.assertEqual(runtime.run_once(), {"completed": 0, "failed": 1})
        self.assertEqual(self.store.quota("x", "a", "action", 1000), {"used": 1, "quota": 1})
        self.now[0] = 1002
        self.assertEqual(runtime.run_once(), {"completed": 1, "failed": 0})
        self.assertGreaterEqual(len(browser.actions), 3)
        request_ids = {entry[3]["requestId"] for entry in browser.actions}
        self.assertEqual(len(request_ids), 1)

    def test_scheduler_reschedules_a_recurring_action(self):
        self.store.save_account("bilibili", "a", "a", {"sessionId": "s"}, now=1)
        item = Activity("bilibili", "BV2", "creator", "https://www.bilibili.com/video/BV2", "标题", "内容", 1, {})
        self.store.ingest("bilibili", "a", [item], 1)
        self.store.schedule("bilibili", "a", "action",
                            {"itemId": "BV2", "action": "watch", "intervalSeconds": 60}, 1,
                            "1234567890abcdef1234567890abcdef")
        first_execution = self.store.due_jobs(1)[0]["payload"]["executionId"]
        browser = FakeBrowser({"items": []})
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        self.assertEqual(runtime.run_once(), {"completed": 1, "failed": 0})
        self.assertEqual(self.store.due_jobs(1059), [])
        next_job = self.store.due_jobs(1060)[0]
        self.assertEqual(next_job["status"], "queued")
        self.assertNotEqual(next_job["payload"]["executionId"], first_execution)

    def test_bilibili_material_is_bounded_and_keeps_read_evidence(self):
        self.store.save_account("bilibili", "a", "a", {"sessionId": "s"}, now=1)
        item = Activity("bilibili", "BV1", "creator", "https://www.bilibili.com/video/BV1", "标题", "内容", 1, {})
        self.store.ingest("bilibili", "a", [item], 1)
        browser = FakeBrowser({"items": []})
        browser.material_value = {
            "language": "zh-CN",
            "subtitles": [{"start": 1.2, "end": 2.8, "content": "字幕"}, {"content": ""}],
            "frames": [{"at": 4, "url": "https://cdn.invalid/f.jpg", "description": "画面"}],
            "pages": [{"page": 1, "part": "第一段"}, {"page": 2, "part": "第二段"}, {"page": 3, "part": "第三段"}],
            "samplePages": 2,
            "sources": [{"url": "https://www.bilibili.com/video/BV1", "kind": "video"}],
        }
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        material = runtime.read_material("bilibili", "a", "BV1")
        self.assertTrue(material["materialOnly"])
        self.assertEqual(material["subtitles"][0]["text"], "字幕")
        self.assertEqual(material["frames"][0]["description"], "画面")
        self.assertEqual([page["page"] for page in material["pages"]], [1, 2])
        self.assertEqual(material["sources"][0]["kind"], "video")

    def test_x_material_deduplicates_thread_and_audits_sources(self):
        self.store.save_account("x", "a", "a", {"sessionId": "s"}, now=1)
        item = Activity("x", "p1", "author", "https://x.com/a/status/p1", "", "正文", 1, {})
        self.store.ingest("x", "a", [item], 1)
        browser = FakeBrowser({"items": []})
        browser.material_value = {
            "thread": [
                {"id": "p1", "author": "author", "text": "展开后的完整正文", "relation": "root"},
                {"id": "p1", "text": "重复"},
                {"id": "p2", "text": "回复", "parentId": "p1"},
            ],
            "sources": [{"id": "p1", "url": "https://x.com/a/status/p1", "kind": "root"}],
            "quoted": {"text": "引用正文", "url": "https://x.com/b/status/q1"},
        }
        runtime = SocialRuntime(self.store, browser, lambda *_: {"ok": True}, lambda: self.now[0])
        material = runtime.read_material("x", "a", "p1")
        self.assertEqual([row["id"] for row in material["thread"]], ["p1", "p2"])
        self.assertEqual(material["thread"][0]["text"], "展开后的完整正文")
        self.assertEqual(material["sources"][0]["kind"], "root")
        self.assertEqual(material["quoted"]["text"], "引用正文")


class SocialFrameCacheTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.store = SocialStore(self.db, FakeVault())
        self.now = 1000
        self.raw = b"\xff\xd8\xff" + b"f" * 24571 + b"\xff\xd9"
        self.image = "data:image/jpeg;base64," + base64.b64encode(self.raw).decode()
        self.source = "https://www.bilibili.com/video/BV1/"
        self.browser = FakeBrowser({"items": [{"bvid": "BV1", "title": "工艺", "url": self.source}]})
        self.browser.material_value = {"frames": [{"at": 5, "description": "打磨", "dataUrl": self.image}],
                                      "sources": [{"url": self.source}]}
        self.model = FakeModel()
        self.runtime = SocialRuntime(self.store, self.browser, lambda *args: True, lambda: self.now)
        self.runtime.login("bilibili", "a")

    def observe(self, draft=False):
        action = {"action": "comment", "mainUid": "", "quota": 10} if draft else None
        self.runtime.observe("bilibili", "a", "qq:100", model=self.model, public_action=action)

    def frame(self):
        return self.store.item("bilibili", "a", "BV1").payload["material"]["frames"][0]

    def test_waits_for_qq_reconciliation_and_preserves_provenance(self):
        self.observe()
        self.assertEqual(self.frame()["dataUrl"], self.image)
        summary = self.store.item("bilibili", "a", "BV1").payload["summary"]
        def uncertain(*args):
            raise SocialError("delivery_pending", "awaiting QQ")
        self.runtime.deliver_with_key = uncertain
        self.assertEqual(self.runtime.deliver_due(), 0)
        self.assertEqual(self.frame()["dataUrl"], self.image)
        checked = []
        def reconcile(key, destination, platform, item):
            checked.append((key, destination, item.item_id))
            return True
        self.now += 61
        self.runtime = SocialRuntime(self.store, self.browser, uncertain, lambda: self.now,
                                     reconcile_with_key=reconcile)
        self.assertEqual(self.runtime.deliver_due(), 1)
        self.assertEqual(len(checked), 1)
        self.assertEqual(self.frame(), {"at": 5.0, "description": "打磨", "sha256": hashlib.sha256(self.raw).hexdigest()})
        item = self.store.item("bilibili", "a", "BV1")
        self.assertEqual((item.url, item.payload["summary"]), (self.source, summary))
        self.assertEqual(item.payload["material"]["sources"][0]["url"], self.source)
        self.observe()
        self.assertEqual(self.runtime.deliver_due(), 0)
        self.assertEqual(self.browser.material_reads, ["BV1"])
        self.assertNotIn("dataUrl", self.frame())

    def test_paused_draft_keeps_pixels_then_stable_draft_can_reconcile_without_them(self):
        self.observe(draft=True)
        self.runtime.deliver_due()
        self.assertEqual(self.frame()["dataUrl"], self.image)
        def paused(item):
            raise SocialError("platform_paused", "fixture")
        self.model.public_draft = paused
        with self.db:
            self.db.execute("UPDATE social_jobs SET attempts=? WHERE kind='auto_action'", (MAX_RETRIES - 1,))
        self.runtime.run_once(self.model)
        self.assertEqual(self.db.execute("SELECT status,last_error FROM social_jobs").fetchone(), ("failed", "platform_paused"))
        self.assertEqual(self.frame()["dataUrl"], self.image)
        with self.db:
            self.db.execute("UPDATE social_jobs SET status='queued',last_error='',attempts=attempts-1")
        def draft(item):
            self.assertEqual(item.payload["material"]["frames"][0]["dataUrl"], self.image)
            return "可见打磨工序。"
        self.model.public_draft = draft
        requests = []
        def publish(platform, account, session, name, payload):
            requests.append(payload)
            if not payload.get("reconcileOnly"):
                raise SocialError("publication_uncertain", "awaiting platform")
            return {"ok": True, "platformId": "12345"}
        self.browser.action = publish
        self.runtime.run_once(self.model)
        self.assertEqual(self.frame()["sha256"], hashlib.sha256(self.raw).hexdigest())
        self.assertNotIn("dataUrl", self.frame())
        self.now += 3601
        self.runtime = SocialRuntime(self.store, self.browser, lambda *args: True, lambda: self.now)
        self.runtime.run_once(self.model)
        self.assertEqual([(r.get("reconcileOnly", False), r["item"]["text"]) for r in requests],
                         [(False, "可见打磨工序。"), (True, "可见打磨工序。")])
        self.assertEqual(requests[0]["requestId"], requests[1]["requestId"])
        self.assertEqual(self.db.execute("SELECT status,json_extract(payload,'$.platformId') FROM social_jobs").fetchone(),
                         ("done", "12345"))

    def test_cancelled_draft_releases_delivered_video(self):
        self.observe(draft=True)
        self.runtime.deliver_due()
        self.assertIn("dataUrl", self.frame())
        self.model.public_draft = lambda item: ""
        self.runtime.run_once(self.model)
        self.assertNotIn("dataUrl", self.frame())
        self.assertEqual(self.db.execute("SELECT status FROM social_jobs").fetchone()[0], "cancelled")
        self.assertFalse(self.browser.actions)

    def test_old_unreadable_jobs_allow_reopening_and_hold_frames_until_recovered(self):
        self.observe()
        with self.db:
            self.db.execute("DROP INDEX social_frame_draft_jobs")
            self.db.executemany("""INSERT INTO social_jobs VALUES(?,'bilibili','a',?,?,'queued',0,1,'')""",
                                [("a" * 32, "auto_action", '{"itemId":'), ("b" * 32, "debrief", "[]")])
        self.store = SocialStore(self.db, self.store.vault)
        self.runtime = SocialRuntime(self.store, self.browser, lambda *args: True, lambda: self.now)
        self.assertEqual(self.runtime.deliver_due(), 1)
        self.assertIn("dataUrl", self.frame())
        for attempt in range(MAX_RETRIES):
            self.runtime.run_once(self.model)
            self.now += 3601
            if attempt < MAX_RETRIES - 1:
                self.assertIn("dataUrl", self.frame())
        self.assertEqual(self.db.execute("SELECT count(*) FROM social_jobs WHERE status='failed'").fetchone(), (2,))
        self.assertNotIn("dataUrl", self.frame())
        self.assertEqual(self.db.execute("SELECT count(*) FROM social_frame_reviews").fetchone(), (0,))

    def test_migration_resumes_in_batches_and_preserves_pending_material(self):
        n = FRAME_RECLAIM_BATCH * 2 + 4
        payload = {"summary": "工艺", "material": self.browser.material_value}
        with self.db:
            for i in range(n):
                ident = f"BV{i}"
                doc = payload
                if i == n - 1:
                    doc = {**payload, "summary": ""}
                elif i == n - 3:
                    doc = {**payload, "material": self.image}
                self.db.execute("INSERT INTO social_items VALUES('bilibili','a',?,'','','','',1,?,1)",
                                (ident, json.dumps(doc)))
                self.db.execute("INSERT INTO social_outbox VALUES('bilibili','a',?,'qq:100','delivered',0,0,'',1)",
                                (ident,))
            # One other recipient has not acknowledged this item.
            self.db.execute("INSERT INTO social_outbox VALUES('bilibili','a',?,'qq:200','queued',0,0,'',NULL)",
                            (f"BV{n - 2}",))
            # Reopening creates the high-water mark from the pre-existing rows.
            self.db.execute("DELETE FROM social_frame_migration")
        self.store = SocialStore(self.db, FakeVault())
        def raw_count():
            return self.db.execute("SELECT count(*) FROM social_items WHERE payload LIKE '%data:image/jpeg%'").fetchone()[0]
        self.store.reclaim_video_frames()
        self.assertEqual(raw_count(), n - FRAME_RECLAIM_BATCH)
        self.store = SocialStore(self.db, FakeVault())
        self.store.reclaim_video_frames()
        self.assertEqual(raw_count(), n - 2 * FRAME_RECLAIM_BATCH)
        self.store.reclaim_video_frames()
        self.assertEqual(raw_count(), 3)
        self.assertEqual(self.db.execute("SELECT last_row,end_row FROM social_frame_migration").fetchone(), (n, n))
        self.assertEqual(self.db.execute("SELECT count(*) FROM social_frame_reviews").fetchone(), (0,))


if __name__ == "__main__":
    unittest.main()
