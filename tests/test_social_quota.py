import sqlite3
import unittest
from unittest.mock import Mock

from test_social_runtime import Activity, FakeBrowser, FakeVault, SocialError, SocialRuntime, SocialStore


class PublicQuotaTests(unittest.TestCase):
    def setUp(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        self.store = SocialStore(db, FakeVault())
        self.store.save_account("bilibili", "a", "a", {"sessionId": "s"}, now=1)
        self.now = 86_370
        self.browser = FakeBrowser({})
        self.runtime = SocialRuntime(self.store, self.browser, None, lambda: self.now)
        item = Activity("bilibili", "BV1", "creator", "https://www.bilibili.com/video/BV1/", "标题", "内容", 1, {})
        self.store.ingest("bilibili", "a", [item], 1)
        self.job = self.store.schedule("bilibili", "a", "action",
                                       {"itemId": "BV1", "action": "comment", "text": "讨论", "quota": 1}, 1)

    def test_pending_publication_needs_capacity_on_its_new_dispatch_day(self):
        submit = self.browser.action
        def temporarily_offline(*args):
            raise SocialError("browser_unavailable", "模拟提交前断网")

        self.browser.action = temporarily_offline
        self.runtime.run_once()
        self.browser.action = submit
        self.now = 86_430
        self.store.reserve_quota("bilibili", "a", "action", 1, self.now, "another-action")
        self.runtime.run_once()
        self.assertEqual(self.browser.actions, [])
        self.assertEqual(self.store.db.execute("SELECT last_error FROM social_jobs WHERE id=?", (self.job,)).fetchone()[0],
                         "quota_exceeded")
        self.now = 172_830
        self.runtime.run_once()
        self.assertEqual(len(self.browser.actions), 1)
        self.assertEqual(self.store.quota("bilibili", "a", "action", self.now)["used"], 1)

    def test_read_only_receipt_lookup_proceeds_on_a_full_day(self):
        def lost_receipt(*args):
            raise SocialError("publication_uncertain", "平台回执延迟")

        self.browser.action = lost_receipt
        self.runtime.run_once()
        self.now = 86_430
        self.store.reserve_quota("bilibili", "a", "action", 1, self.now, "another-action")
        self.browser.action = FakeBrowser.action.__get__(self.browser)
        self.runtime.run_once()
        self.assertEqual(len(self.browser.actions), 1)
        self.assertTrue(self.browser.actions[0][-1]["reconcileOnly"])
        self.assertEqual(self.store.quota("bilibili", "a", "action", self.now)["used"], 1)

    def test_existing_same_day_reservation_is_reused_after_worker_upgrade(self):
        args = ("bilibili", "a", "action", 1, self.now, "old-job:action")
        self.assertEqual(self.store.reserve_quota(*args), 1)
        self.assertEqual(self.store.reserve_quota(*args, per_day=True), 1)
        self.assertEqual(self.store.quota("bilibili", "a", "action", self.now)["used"], 1)

    def test_drafting_across_midnight_honors_new_day_without_regenerating_text(self):
        with self.store.db:
            self.store.db.execute("UPDATE social_jobs SET status='cancelled' WHERE id=?", (self.job,))
        self.store.schedule("bilibili", "a", "auto_action", {"itemId": "BV1", "action": "comment", "quota": 1}, 1)
        self.store.reserve_quota("bilibili", "a", "action", 1, 86_430, "another-action")
        def slow_draft(_item):
            self.now = 86_430
            return "讨论"

        model = Mock()
        model.public_draft.side_effect = slow_draft
        self.runtime.run_once(model)
        self.assertEqual(self.browser.actions, [])
        self.now = 172_830
        self.runtime.run_once(model)
        model.public_draft.assert_called_once()
        self.assertEqual(len(self.browser.actions), 1)
