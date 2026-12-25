"""Exercise private social delivery through the QQ worker with an offline bot."""
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

FILES = Path(__file__).resolve().parents[1] / "platform/openwrt/package/elysiumd/files"
sys.path.insert(0, str(FILES))
from chat_social_bridge import BridgeError
from chat_social_qq import WorkerQQDelivery
from chat_social_runtime import Activity, MAX_RETRIES, SocialRuntime, SocialStore
from worker import Failure, History, Worker


def finish(coroutine):
    # Every bot reply in this fixture is immediately available. No network
    # listener or event-loop socketpair is needed to exercise the real sender.
    try:
        coroutine.send(None)
    except StopIteration as done:
        return done.value
    finally:
        coroutine.close()
    raise AssertionError("unexpected pending I/O")


class OfflineBot:
    def __init__(self):
        self.account = "900"
        self.messages = []
        self.sends = 0
        self.lookups = []
        self.drop = False
        self.before_identity = None
        self.before_history = None

    async def call(self, method, args=None):
        if method == "get_login_info":
            if self.before_identity:
                self.before_identity()
            return {"user_id": self.account}
        if method == "send_private_msg":
            self.sends += 1
            self.messages.append({
                "self_id": self.account, "target_id": args["user_id"], "sender": {"user_id": self.account},
                "message_type": "private", "message": args["message"], "message_seq": self.sends,
                "message_id": -self.sends,
            })
            if self.drop:
                raise TimeoutError("receipt lost")
            return {"message_id": -self.sends}
        if method == "get_friend_msg_history":
            self.lookups.append(dict(args))
            if self.before_history:
                self.before_history()
            end = int(args["message_seq"]) or len(self.messages)
            return {"messages": self.messages[max(0, end - args["count"]):end]}
        raise AssertionError(method)


class WorkerQQDeliveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.history_path = str(Path(temp.name) / "chat.sqlite")
        self.bot = OfflineBot()
        self.binding = ("900", "100")
        self.item = Activity("x", "20", "作者", "https://x.com/user/status/20", "", "正文", 1, {})
        self.connect()

    def connect(self):
        self.history = History(self.history_path)
        self.addCleanup(self.history.db.close)
        self.worker = Worker(self.history, self.bot, None)
        self.worker.permissions({"accountId": self.bot.account, "friends": "100 200", "groups": ""})
        self.worker.account = self.bot.account
        self.worker.directory = {("private", "100"): {}, ("private", "200"): {}}
        self.worker.login = {"phase": "online"}
        self.bridge = WorkerQQDelivery(self.worker, lambda: self.binding)

    def send(self, item=None, destination="qq:100"):
        return finish(self.bridge("outbox-1", destination, "x", item or self.item))

    def test_normal_worker_send_has_replayable_receipt_and_preserves_source(self):
        item = replace(self.item, payload={"summary": "摘" * 4000})
        receipt = self.send(item)
        self.assertEqual(receipt, {"ok": True, "messageId": "-1", "deliveryId": "outbox-1"})
        text = self.bot.messages[0]["message"][0]["data"]["text"]
        self.assertLessEqual(len(text), 4000)
        self.assertIn(self.item.url, text)
        self.assertEqual(self.history.db.execute("SELECT text FROM messages").fetchone()[0], text)
        self.assertEqual(self.history.usage("900")["sent"], 1)
        self.assertEqual(self.history.used_today("900"), 0)
        self.history.db.close()
        self.connect()
        self.assertEqual(self.send(), receipt)
        self.assertEqual(self.bot.sends, 1)
        self.assertEqual(self.bot.lookups, [])

    def test_worker_history_recovers_after_crash_before_receipt_commit(self):
        # Inject a SQLite failure after the worker stored its confirmed outgoing message.
        self.history.db.execute("""CREATE TRIGGER simulate_crash BEFORE UPDATE OF message_id
            ON social_qq_receipts BEGIN SELECT RAISE(ABORT, 'crash'); END""")
        with self.assertRaises(BridgeError) as error:
            self.send()
        self.assertEqual(error.exception.code, "delivery_pending")
        self.history.db.execute("DROP TRIGGER simulate_crash")
        self.history.db.close()
        self.connect()
        self.assertEqual(self.send()["messageId"], "-1")
        self.assertEqual(self.bot.lookups, [])
        self.assertEqual(self.bot.sends, 1)

    def test_lost_receipt_is_reconciled_with_qq_across_restart_and_changed_summary(self):
        self.bot.drop = True
        with self.assertRaises(BridgeError) as error:
            self.send()
        self.assertEqual(error.exception.code, "delivery_pending")
        self.assertEqual(self.history.db.execute("SELECT count(*) FROM messages").fetchone()[0], 0)
        self.history.db.close()
        self.connect()
        for seq in range(2, 65):
            self.bot.messages.append({"message_seq": seq, "message": []})
        self.assertEqual(self.send(replace(self.item, text="后来更新的摘要"))["messageId"], "-1")
        self.assertEqual([row["user_id"] for row in self.bot.lookups], ["100", "100"])
        self.assertEqual(self.bot.sends, 1)

    def test_uncertain_outcome_does_not_resend_or_accept_a_different_message(self):
        self.bot.drop = True
        with self.assertRaises(BridgeError):
            self.send()
        sent = self.bot.messages.pop()
        for fields in ({"sender": {"user_id": "100"}}, {"target_id": "200"}, {"self_id": "901"},
                       {"message_type": "group"}, {"message_id": ""}, {}):
            self.bot.messages[:] = [dict(sent, **fields)] if fields else []
            with self.assertRaises(BridgeError) as error:
                self.send()
            self.assertEqual(error.exception.code, "delivery_pending")
        self.assertEqual(self.bot.sends, 1)

    def test_only_the_sender_owning_the_ambiguous_message_pauses(self):
        self.worker.config = {"rules": {}}
        self.bot.drop = True
        revision = self.worker.revision
        with self.assertRaises(BridgeError):
            self.send()
        self.assertTrue(self.worker.reply_status()["enabled"])
        self.assertTrue(self.worker.reply_status()["restoreEligible"])
        self.assertEqual(self.worker.revision, revision)
        with self.assertRaises(TimeoutError):
            finish(self.worker.send("private", "100", "普通 QQ 回复", revision, automatic=True))
        self.assertFalse(self.worker.reply_status()["enabled"])
        self.assertFalse(self.worker.reply_status()["restoreEligible"])

    def test_qq_identity_and_current_main_are_checked_before_dispatch(self):
        with self.assertRaises(BridgeError):
            self.send(destination="qq:200")
        self.bot.before_identity = lambda: setattr(self, "binding", ("900", "200"))
        with self.assertRaises(Failure):
            self.send()
        self.assertEqual(self.bot.sends, 0)
        self.assertEqual(self.history.db.execute("SELECT count(*) FROM social_qq_receipts").fetchone()[0], 0)
        self.bot.before_identity = None
        self.binding = ("900", "100")
        self.assertEqual(self.send()["messageId"], "-1")
        self.bot.account = "901"
        self.binding = ("901", "100")
        self.history.db.close()
        self.connect()
        with self.assertRaises(BridgeError) as error:
            self.send()
        self.assertEqual(error.exception.code, "delivery_binding_changed")
        self.assertEqual(self.bot.sends, 1)

    def test_revoked_grant_during_history_lookup_cannot_confirm_receipt(self):
        self.bot.drop = True
        with self.assertRaises(BridgeError):
            self.send()
        self.bot.before_history = lambda: self.worker.allowed.clear()
        with self.assertRaises(BridgeError):
            self.send()
        self.assertEqual(self.history.db.execute("SELECT message_id FROM social_qq_receipts").fetchone()[0], "")
        self.assertEqual(self.bot.sends, 1)

    def test_outbox_reconciles_through_prolonged_history_outage_and_restart(self):
        now = 100

        def open_runtime():
            store = SocialStore(self.history.db)
            return SocialRuntime(store, None, None, lambda: now, self.bridge, self.bridge.reconcile)

        runtime = open_runtime()
        runtime.store.ingest_and_enqueue("x", "profile", [self.item], {self.item.item_id}, "qq:100", now)
        self.bot.drop = True
        self.assertEqual(finish(runtime.deliver_due_async()), 0)
        saved = self.bot.messages.pop()
        first_key, = self.history.db.execute("SELECT delivery_id FROM social_qq_receipts").fetchone()
        for retry in range(1, MAX_RETRIES + 4):
            state, attempts, due = self.history.db.execute("SELECT status, attempts, next_at FROM social_outbox").fetchone()
            self.assertEqual((state, attempts), ("reconciling", retry))
            self.assertLessEqual(due - now, 3600)
            self.assertGreaterEqual(due - now, 30)
            self.assertEqual(runtime.store.due(now), [])
            now = due
            if retry == MAX_RETRIES:
                # A second shutdown while a read-only check is in flight.
                self.assertEqual(runtime.store.claim_due(now)[0]["status"], "reconciling")
                self.history.db.close()
                self.connect()
                runtime = open_runtime()
            if retry == MAX_RETRIES + 3:
                self.bot.messages[:] = [saved]
            result = finish(runtime.deliver_due_async())
            self.assertEqual(result, int(retry == MAX_RETRIES + 3))
        self.assertEqual(self.history.db.execute("SELECT status FROM social_outbox").fetchone()[0], "delivered")
        self.assertEqual(tuple(self.history.db.execute("SELECT delivery_id, message_id FROM social_qq_receipts").fetchone()),
                         (first_key, "-1"))
        self.assertEqual(self.bot.sends, 1)

    def test_reconciliation_never_sends_when_qq_journal_is_missing(self):
        with self.assertRaises(BridgeError) as error:
            finish(self.bridge.reconcile("unknown-key", "qq:100", "x", self.item))
        self.assertEqual(error.exception.code, "delivery_pending")
        self.assertEqual(self.bot.sends, 0)


if __name__ == "__main__":
    unittest.main()
