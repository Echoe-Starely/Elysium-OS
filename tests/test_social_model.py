"""Use the worker's actual completion path with an in-memory model endpoint."""
import asyncio
import base64
import json
import sqlite3
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

FILES = Path(__file__).resolve().parents[1] / "platform/openwrt/package/elysiumd/files"
sys.path.insert(0, str(FILES))
import worker
from chat_social_model import ChatSocialModel
from chat_social_runtime import Activity, SocialError, SocialRuntime, SocialStore
from test_social_runtime import FakeBrowser, FakeVault


class SocialModelTests(unittest.IsolatedAsyncioTestCase):
    async def test_worker_completion_summarizes_selected_frame_then_queues_once(self):
        loop = asyncio.get_running_loop()
        owner = threading.get_ident()
        model_requests = []
        jpeg = "data:image/jpeg;base64," + base64.b64encode(b"\xff\xd8\xff\xe0offline\xff\xd9").decode()

        def config():
            self.assertEqual(threading.get_ident(), owner)
            return {"model": "fixture", "baseUrl": "https://example.invalid/v1", "apiKey": "test-only-key"}

        async def post(_url, token, request, _timeout):
            self.assertEqual(token, "test-only-key")
            self.assertEqual(threading.get_ident(), owner)
            self.assertNotIn("tools", request)
            content = request["messages"][-1]["content"]
            self.assertNotIn("test-only-key", str(request["messages"]))
            model_requests.append(content)
            if isinstance(content, str):
                self.assertEqual(json.loads(content)["interest"], "工艺")
                answer = '["BV1"]'
            else:
                self.assertEqual(content[-1], {"type": "image_url", "image_url": {"url": jpeg}})
                self.assertIn("0.0 秒", content[-2]["text"])
                answer = "开头的采样画面展示了打磨工序。"
            return {"choices": [{"message": {"content": answer}}], "usage": {"total_tokens": 10}}

        def run_job():
            self.assertNotEqual(threading.get_ident(), owner)
            db = sqlite3.connect(":memory:")
            try:
                store = SocialStore(db, FakeVault())
                browser = FakeBrowser({"items": [{"bvid": "BV1", "title": "工艺视频"}]})
                browser.material_value = {"frames": [{"at": 0, "dataUrl": jpeg}, {"at": 1, "dataUrl": "javascript:bad"}]}
                runtime = SocialRuntime(store, browser, lambda *_: True, lambda: 100)
                runtime.login("bilibili", "tester")
                store.schedule("bilibili", "tester", "observe", {"destination": "qq:100", "interest": "工艺"}, 1)
                result = runtime.run_once(ChatSocialModel(worker.complete, config, loop))
                self.assertEqual(result, {"completed": 1, "failed": 0})
                self.assertEqual(store.due(100)[0]["itemId"], "BV1")
                self.assertEqual(store.item("bilibili", "tester", "BV1").payload["summary"], "开头的采样画面展示了打磨工序。")
                self.assertEqual(browser.material_reads, ["BV1"])
            finally:
                db.close()

        with patch.object(worker, "post", post):
            await asyncio.to_thread(run_job)
        self.assertEqual(len(model_requests), 2)

    async def test_saved_feed_scope_reaches_the_summary_model(self):
        async def complete(config, messages):
            self.assertIn("已保存的关注动态", messages[0]["content"])
            evidence = json.loads(messages[-1]["content"])["evidence"]
            self.assertEqual(evidence["sourceScope"], "saved_feed")
            self.assertEqual(evidence["postOrDescription"], "原帖")
            self.assertEqual(evidence["quoted"]["text"], "引用")
            self.assertEqual(evidence["kind"], "repost")
            self.assertEqual(evidence["timelineContext"], "Reader reposted")
            return "依据已保存的关注动态整理。", 0

        model = ChatSocialModel(complete, lambda: {"model": "fixture"}, asyncio.get_running_loop())
        material = {"sourceScope": "saved_feed", "quoted": {"text": "引用"}}
        item = Activity("x", "p1", "", "", "", "原帖", 1,
                        {"material": material, "kind": "repost", "timelineContext": "Reader reposted"})
        self.assertEqual(await asyncio.to_thread(model.summarize, "x", item, ""), "依据已保存的关注动态整理。")

    async def test_selection_sees_quote_content_after_persistent_queue_load(self):
        async def complete(config, messages):
            card, = json.loads(messages[-1]["content"])["candidates"]
            self.assertEqual(card["kind"], "repost")
            self.assertEqual(card["quoted"], {"author": "maker", "text": "珐琅的烧制工艺"})
            return '["p1"]', 0

        model = ChatSocialModel(complete, lambda: {"model": "fixture"}, asyncio.get_running_loop())
        def read_pending():
            db = sqlite3.connect(":memory:")
            try:
                store = SocialStore(db, FakeVault())
                payload = {"kind": "repost", "material": {"quoted": {"author": "maker", "text": "珐琅的烧制工艺"}}}
                card = Activity("x", "p1", "alice", "https://x.com/alice/status/1", "", "转发", 1, payload)
                store.ingest("x", "personal", [card], 1, destination="qq:100", criteria="crafts")
                cards, _ = store.recommendation_candidates("x", "personal", "qq:100", 2, "crafts")
                return model.select("x", cards, "工艺")
            finally:
                db.close()

        self.assertEqual(await asyncio.to_thread(read_pending), ["p1"])

    async def test_selection_rejects_fabricated_ids_and_same_loop_invocation(self):
        async def complete(config, messages):
            return '["fabricated"]', 0

        bridge = ChatSocialModel(complete, lambda: {"model": "fixture"}, asyncio.get_running_loop())
        item = Activity("x", "p1", "", "", "", "正文", 1, {})
        with self.assertRaises(SocialError) as rejected:
            await asyncio.to_thread(bridge.select, "x", [item], "")
        self.assertEqual(rejected.exception.code, "model_selection")
        with self.assertRaises(SocialError) as rejected:
            bridge.select("x", [item], "")
        self.assertEqual(rejected.exception.code, "model_unavailable")


if __name__ == "__main__":
    unittest.main()
