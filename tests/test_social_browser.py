import tempfile
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

FILES = Path(__file__).resolve().parents[1] / "platform/openwrt/package/elysiumd/files"
sys.path.insert(0, str(FILES))
from chat_browser_network import platform_resource
from chat_social_browser import BrowserError, SocialBrowser


class Page:
    identities = {}
    calls = []
    plans = []
    acknowledged = None
    logged_out = True

    def __init__(self, profile, origins, port):
        self.profile = profile
        self.process = SimpleNamespace(poll=lambda: None)
        self.following = False
        self.url = ""
        self.t = 0

    def start(self): pass
    def close(self): pass
    def frame(self): return {"frameId": "visible", "image": "fixture"}
    def act(self, action): return {"frameId": "next"}
    def rpc(self, method, args):
        assert method == "WebDriver:Navigate"
        self.url = args["url"]

    def script(self, code, platform, operation, ident):
        if operation == "identity":
            return self.identities.get(platform)
        if operation == "signedOut":
            return self.logged_out
        if operation == "snapshot":
            if platform == "x" and not self.following:
                self.following = True
                return {"changedTab": True}
            return {"items": [{"id": "123"}]}
        if operation == "play":
            return {"at": self.t}
        if operation == "playback":
            self.t += 1
            return {"at": self.t}
        if operation == "material":
            return {"subtitles": [{"start": 0, "end": 2, "content": "fixture"}], "frames": []}

    def async_script(self, code, operation, name, item, identity=None, plan=None):
        if name == "accountStatus":
            who = self.identities.get(operation)
            return {"identity":who} if who else {"signedOut":self.logged_out}
        self.calls.append(operation)
        self.plans.append(plan)
        if operation == "prepare":
            return {"before": [], "aid": "456", "body": item.get("text", "share"), "started": 123}
        if isinstance(self.acknowledged, BaseException):
            raise self.acknowledged
        return self.acknowledged


class BrowserTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.now = 1000
        self.params = {"platform": "x", "accountId": "personal"}
        Page.identities = {}
        Page.calls = []
        Page.plans = []
        Page.acknowledged = None
        Page.logged_out = True
        self.backend = self.restart()

    def restart(self):
        return SocialBrowser({"x": 1234, "bilibili": 2345}, Path(self.temp.name), Page,
                             lambda: self.now, lambda amount: setattr(self, "now", self.now + amount))

    def authorize(self, platform="x", identity="user"):
        self.params["platform"] = platform
        Page.identities[platform] = identity
        login = self.backend.request("login", self.params)
        self.params["sessionId"] = login["sessionId"]
        return login

    def test_login_requires_visible_identity_and_confines_operator(self):
        pending = self.backend.request("login", self.params)
        self.assertEqual(pending, {"phase": "authorization_pending"})
        self.assertEqual(self.backend.request("loginFrame", self.params)["frameId"], "visible")
        self.assertFalse(list(Path(self.temp.name).rglob("grant.json")))
        with self.assertRaisesRegex(BrowserError, "busy"):
            self.backend.request("login", dict(self.params, accountId="other"))
        self.authorize()
        with self.assertRaisesRegex(BrowserError, "login_required"):
            self.backend.request("loginInput", dict(self.params, input={"type": "text"}))

    def test_grants_survive_a_restart_and_bind_observed_account(self):
        grant = self.authorize()
        self.backend.close()
        self.backend = self.restart()
        refresh = self.backend.request("refresh", self.params)
        self.assertEqual(refresh["sessionId"], grant["sessionId"])
        snapshot = self.backend.request("snapshot", self.params)
        self.assertEqual(snapshot["items"], [{"id": "123"}])
        for update in ({"accountId": "other"}, {"platform": "bilibili"}, {"sessionId": "x" * 64}):
            with self.assertRaisesRegex(BrowserError, "login_required"):
                self.backend.request("snapshot", dict(self.params, **update))
        Page.identities["x"] = "another-user"
        with self.assertRaisesRegex(BrowserError, "login_required"):
            self.backend.request("snapshot", self.params)
        self.assertNotEqual(self.authorize(identity="another-user")["sessionId"], grant["sessionId"])

    def test_following_collects_recycled_windows_without_duplicate_rows(self):
        self.authorize()
        windows = iter(({"items":[{"id":"102"},{"id":"101"}]}, {"items":[{"id":"101"},{"id":"100"}]}))
        from unittest.mock import patch
        def observe(operation, ident=None):
            if operation == "newFollowing":
                return False
            if operation == "scrollFollowing":
                return True
            return next(windows, {"items":[{"id":"100"}]})
        with patch.object(self.backend, "_observe", side_effect=observe):
            rows = self.backend._following({"items":[{"id":"103"},{"id":"102"}]})["items"]
        self.assertEqual([row["id"] for row in rows], ["103","102","101","100"])

    def test_following_account_change_prevents_returning_a_different_feed(self):
        from unittest.mock import patch
        self.authorize()
        wait = self.backend._wait

        def switch_on_tabs(operation, *args, **kwargs):
            result = wait(operation, *args, **kwargs)
            if operation == "snapshot" and result.get("changedTab"):
                Page.identities["x"] = "different-account"
            return result

        with patch.object(self.backend, "_wait", side_effect=switch_on_tabs):
            with self.assertRaisesRegex(BrowserError, "login_required"):
                self.backend.request("snapshot", self.params)

        Page.identities["x"] = "user"
        def logout_after_scroll(snapshot):
            Page.identities.pop("x")
            return snapshot

        with patch.object(self.backend, "_following", side_effect=logout_after_scroll):
            with self.assertRaisesRegex(BrowserError, "login_required"):
                self.backend.request("snapshot", self.params)

    def test_network_and_navigation_targets(self):
        self.assertTrue(platform_resource(b"X", "pbs.twimg.com", 443))
        self.assertTrue(platform_resource(b"B", "i0.hdslb.com", 443))
        for host in ("eviltwimg.com", "x.com.example.com", "bilibili.com", "127.0.0.1"):
            self.assertFalse(platform_resource(b"X", host, 443))
        self.assertFalse(platform_resource(b"B", "bilibili.com", 80))
        self.authorize()
        with self.assertRaisesRegex(BrowserError, "browser_request"):
            self.backend.request("material", dict(self.params, itemId="https://127.0.0.1/"))

    def test_bilibili_watch_and_subtitles(self):
        self.authorize("bilibili", "54321")
        ident = "BV1ab411c7p8"
        result = self.backend.request("material", dict(self.params, itemId=ident))
        self.assertEqual(result["subtitles"][0]["content"], "fixture")
        watched = self.backend.request("action", dict(self.params, name="watch",
                    payload={"requestId": "watch-1", "item": {"itemId": ident}}))
        self.assertGreater(watched["at"], 0)
        self.assertEqual(self.backend.browser.url, "https://www.bilibili.com/video/" + ident + "/")

    def test_broken_page_is_distinct_from_confirmed_signed_out(self):
        for platform in ("x", "bilibili"):
            self.authorize(platform, "1234")
            del Page.identities[platform]
            Page.logged_out = False
            with self.assertRaisesRegex(BrowserError, "browser_unavailable"):
                self.backend.request("snapshot", self.params)
            with self.assertRaisesRegex(BrowserError, "browser_unavailable"):
                self.backend.request("login", self.params)
            Page.logged_out = True
            with self.assertRaisesRegex(BrowserError, "login_required"):
                self.backend.request("snapshot", self.params)

    def test_uncertain_write_only_reconciles_after_restart(self):
        self.authorize("bilibili", "54321")
        payload = {"requestId":"exec:first", "item":{"itemId":"BV1ab411c7p8", "text":"original"}}
        request = dict(self.params, name="comment", payload=payload)
        Page.acknowledged = ConnectionResetError()
        with self.assertRaisesRegex(BrowserError, "publication_uncertain"):
            self.backend.request("action", request)
        Page.acknowledged = None
        payload["reconcileOnly"] = True
        self.backend.close()
        self.backend = self.restart()
        with self.assertRaisesRegex(BrowserError, "publication_uncertain"):
            self.backend.request("action", request)
        with self.assertRaisesRegex(BrowserError, "publication_uncertain"):
            self.backend.request("action", dict(request, payload=dict(payload, requestId="exec:other")))
        self.assertEqual(Page.calls, ["prepare", "submit", "reconcile"])
        Page.acknowledged = {"id": "1234567"}
        receipt = self.backend.request("action", request)
        self.assertEqual(receipt["confirmedBy"], "reconcile")
        self.assertEqual(self.backend.request("action", request), receipt)
        self.assertEqual(Page.calls.count("submit"), 1)
        payload["item"]["text"] = "another body"
        with self.assertRaisesRegex(BrowserError, "publication_conflict"):
            self.backend.request("action", request)

    def test_reconcile_only_without_a_local_record_cannot_publish(self):
        self.authorize("bilibili", "54321")
        request = dict(self.params, name="share", payload={"requestId":"unknown", "reconcileOnly":True,
                       "item":{"itemId":"BV1ab411c7p8","message":"fixture"}})
        with self.assertRaisesRegex(BrowserError, "publication_uncertain"):
            self.backend.request("action", request)
        self.assertEqual(Page.calls, [])

    def test_pending_remote_id_and_history_cursor_survive_provider_restart(self):
        self.authorize("bilibili", "54321")
        request = dict(self.params, name="mention", payload={"requestId":"job:mention",
                       "item":{"itemId":"BV1ab411c7p8","text":"test","targetUid":"98"}})
        Page.acknowledged = {"pendingId":"987654321"}
        with self.assertRaisesRegex(BrowserError, "publication_uncertain"):
            self.backend.request("action", request)
        self.backend.close()
        self.backend = self.restart()
        Page.acknowledged = {"cursor":"4"}
        with self.assertRaisesRegex(BrowserError, "publication_uncertain"):
            self.backend.request("action", request)
        self.assertEqual(Page.plans[-1]["pendingId"],"987654321")
        self.backend.close()
        self.backend = self.restart()
        Page.acknowledged = {"id":"987654321"}
        self.assertEqual(self.backend.request("action", request)["targetUid"],"98")
        self.assertEqual(Page.plans[-1]["cursor"],"4")
        self.assertEqual(Page.calls.count("submit"),1)

    def test_publication_refusal_is_not_a_receipt(self):
        self.authorize("bilibili", "54321")
        Page.acknowledged = {"rejected": True}
        request = dict(self.params, name="mention", payload={"requestId":"exec:mention",
                       "item":{"itemId":"BV1ab411c7p8", "text":"test", "targetUid":"98"}})
        for _ in range(2):
            with self.assertRaisesRegex(BrowserError, "publication_rejected"):
                self.backend.request("action", request)
        self.assertEqual(Page.calls, ["prepare", "submit"])


if __name__ == "__main__":
    unittest.main()
