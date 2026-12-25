import json
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

FILES = Path(__file__).resolve().parents[1] / "platform/openwrt/package/elysiumd/files"
sys.path.insert(0, str(FILES))
from chat_social_bridge import (  # noqa: E402
    BridgeError,
    BrowserRpcBridge,
    QQDeliveryBridge,
    UnixJsonRpcTransport,
    render_activity,
)
from chat_social_runtime import Activity  # noqa: E402


class FakeTransport:
    def __init__(self):
        self.calls = []
        self.result = {"sessionId": "s1"}

    def request(self, method, params):
        self.calls.append((method, params))
        return {"ok": True, "result": self.result}


class SocialBridgeTests(unittest.TestCase):
    def test_public_action_distinguishes_connect_failure_from_lost_reply(self):
        sock = MagicMock()
        sock.__enter__.return_value = sock
        rpc = BrowserRpcBridge(UnixJsonRpcTransport("/tmp/private-browser.sock"))
        args = ("bilibili", "acct", "session", "comment", {"requestId": "job:abc", "item": {"text": "test"}})
        with patch("chat_social_bridge.socket.socket", return_value=sock), \
             patch("chat_social_bridge.socket.AF_UNIX", 1, create=True):
            sock.connect.side_effect = OSError("before send")
            with self.assertRaises(BridgeError) as before:
                rpc.action(*args)
            self.assertEqual(before.exception.code, "browser_unavailable")
            sock.sendall.assert_not_called()
            sock.connect.side_effect = None
            sock.recv.side_effect = TimeoutError("reply lost")
            with self.assertRaises(BridgeError) as after:
                rpc.action(*args)
            self.assertEqual(after.exception.code, "publication_uncertain")
            sock.sendall.assert_called_once()
            sock.recv.side_effect = None
            sock.recv.return_value = b"broken\n"
            with self.assertRaises(BridgeError) as invalid:
                rpc.action(*args)
            self.assertEqual(invalid.exception.code, "publication_uncertain")

    def test_browser_rpc_bridge_binds_platform_account_and_request_id(self):
        transport = FakeTransport()
        bridge = BrowserRpcBridge(transport)
        self.assertEqual(bridge.login("x", "personal")["sessionId"], "s1")
        bridge.refresh("x", "personal", "s1")
        bridge.snapshot("bilibili", "personal", "s1")
        bridge.material("bilibili", "personal", "s1", "BV1")
        bridge.action("x", "personal", "s1", "quote", {"requestId": "job-1", "item": {"text": "补充"}})
        self.assertEqual([method for method, _ in transport.calls],
                         ["login", "refresh", "snapshot", "material", "action"])
        self.assertEqual(transport.calls[-1][1]["payload"]["requestId"], "job-1")
        self.assertEqual(transport.calls[-1][1]["platform"], "x")
        with self.assertRaises(BridgeError):
            bridge.snapshot("other", "personal", "s1")
        with self.assertRaises(BridgeError):
            bridge.action("x", "personal", "s1", "reply", {"text": "x" * (256 * 1024)})

    def test_browser_rpc_bridge_rejects_failed_or_oversized_responses(self):
        transport = FakeTransport()
        bridge = BrowserRpcBridge(transport)
        transport.request = lambda method, params: {"ok": False, "error": "provider detail"}
        with self.assertRaisesRegex(BridgeError, "没有确认"):
            bridge.login("x", "personal")
        for code in ("feed_unavailable", "browser_identity"):
            transport.request = lambda method, params: {"ok": False, "error": {"code": code}}
            with self.assertRaises(BridgeError) as caught:
                bridge.snapshot("x", "personal", "s1")
            self.assertEqual(caught.exception.code, code)
        transport.request = lambda method, params: {"ok": True, "result": {"text": "x" * (6 * 1024 * 1024)}}
        with self.assertRaises(BridgeError):
            bridge.snapshot("x", "personal", "s1")

    def test_unix_transport_rejects_unsafe_paths_before_io(self):
        with self.assertRaises(BridgeError):
            UnixJsonRpcTransport("relative.sock")
        with self.assertRaises(BridgeError):
            UnixJsonRpcTransport("/" + "a" * 100)
        with self.assertRaises(BridgeError):
            UnixJsonRpcTransport("/tmp/" + "é" * 60)
        with self.assertRaises(BridgeError):
            UnixJsonRpcTransport("/tmp/elysium-browser.sock", float("nan"))

    def test_unix_transport_rejects_trailing_response_data(self):
        class Connection:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def settimeout(self, value):
                self.timeout = value

            def connect(self, path):
                self.path = path

            def sendall(self, body):
                self.request_id = json.loads(body)["id"]

            def recv(self, size):
                return (json.dumps({"id": self.request_id, "ok": True}).encode() +
                        b"\nextra")

        with patch("chat_social_bridge.socket.socket", return_value=Connection()), \
             patch("chat_social_bridge.socket.AF_UNIX", 1, create=True), \
             patch("chat_social_bridge.socket.SOCK_STREAM", 2, create=True):
            with self.assertRaises(BridgeError) as error:
                UnixJsonRpcTransport(str(Path.cwd() / "elysium-browser.sock")).request("snapshot", {})
        self.assertEqual(error.exception.code, "browser_response_invalid")

    def test_peer_identity_is_checked_before_login_input_leaves_worker(self):
        sock = MagicMock()
        sock.__enter__.return_value = sock
        sock.getsockopt.return_value = struct.pack("3i", 12, 10004, 10001)
        with patch("chat_social_bridge.socket.socket", return_value=sock), \
             patch("chat_social_bridge.socket.SO_PEERCRED", 17, create=True), \
             patch("chat_social_bridge.socket.AF_UNIX", 1, create=True):
            rpc = UnixJsonRpcTransport(str(Path.cwd() / "browser.sock"), expected_uid=10003)
            with self.assertRaises(BridgeError) as error:
                rpc.request("loginInput", {"input": {"text": "fixture"}})
            self.assertEqual(error.exception.code, "browser_identity")
            sock.sendall.assert_not_called()
            chunks = []
            def acknowledge(payload):
                body = json.dumps({"id": json.loads(payload)["id"], "ok": True}).encode() + b"\n"
                chunks.extend([body[:5], body[5:]])
            sock.getsockopt.return_value = struct.pack("3i", 12, 10003, 10001)
            sock.sendall.side_effect = acknowledge
            sock.recv.side_effect = lambda _size: chunks.pop(0)
            self.assertTrue(rpc.request("loginFrame", {})["ok"])

    def test_activity_rendering_rejects_invalid_fields(self):
        self.assertIn("[X] alice", render_activity(Activity("x", "p1", "alice", "url", 3, "正文", 1, {})))
        with self.assertRaises(BridgeError):
            render_activity(Activity("x", "p1", "alice", "url", "标题", "\ud800", 1, {}))

    def test_qq_delivery_bridge_requires_online_identity_and_confirmed_receipt(self):
        item = Activity("x", "p1", "alice", "https://x.com/alice/status/p1", "标题", "正文", 1,
                        {"summary": "摘要"})
        calls = []

        def send(kind, target, text, key):
            calls.append((kind, target, text, key))
            return {"ok": True, "messageId": "m1"}

        bridge = QQDeliveryBridge(
            lambda: {"phase": "online", "accountId": "900"}, send,
            main_account="100",
            authorize=lambda kind, target: kind == "private" and target == "100",
        )
        pending = bridge("delivery-1", "qq:100", "x", item)
        with self.assertRaises(StopIteration) as finished:
            pending.send(None)
        result = finished.exception.value
        self.assertEqual(result["deliveryId"], "delivery-1")
        self.assertEqual((calls[0][0], calls[0][1]), ("private", "100"))
        self.assertIn("摘要", calls[0][2])
        self.assertEqual(calls[0][3], "delivery-1")

        mismatch = QQDeliveryBridge(
            lambda: {"phase": "online", "accountId": "900"}, send,
            main_account="100",
            authorize=lambda kind, target: True,
        )
        pending = mismatch("delivery-mismatch", "qq:101", "x", item)
        with self.assertRaises(BridgeError) as error:
            pending.send(None)
        self.assertEqual(error.exception.code, "destination_not_main")

        fixed_main_mismatch = QQDeliveryBridge(
            lambda: {"phase": "online", "accountId": "900"}, send, main_account="100",
            authorize=lambda kind, target: True,
        )
        pending = fixed_main_mismatch("delivery-fixed-main", "qq:200", "x", item)
        with self.assertRaises(BridgeError) as error:
            pending.send(None)
        self.assertEqual(error.exception.code, "destination_not_main")

        offline = QQDeliveryBridge(
            lambda: {"phase": "offline", "accountId": "900"}, send,
            main_account="100", authorize=lambda kind, target: True,
        )
        pending = offline("delivery-2", "qq:group:300", "x", item)
        with self.assertRaises(BridgeError):
            pending.send(None)

        unconfirmed = QQDeliveryBridge(
            lambda: {"phase": "online", "accountId": "900"},
            lambda *args: {"ok": True}, main_account="100",
            authorize=lambda kind, target: True,
        )
        pending = unconfirmed("delivery-3", "qq:100", "x", item)
        with self.assertRaises(BridgeError):
            pending.send(None)

        unauthorized = QQDeliveryBridge(
            lambda: {"phase": "online", "accountId": "900"}, send,
            main_account="100", authorize=lambda kind, target: False,
        )
        pending = unauthorized("delivery-4", "qq:100", "x", item)
        with self.assertRaisesRegex(BridgeError, "尚未获得"):
            pending.send(None)

        missing_authorizer = QQDeliveryBridge(
            lambda: {"phase": "online", "accountId": "900"}, send,
            main_account="100",
        )
        pending = missing_authorizer("delivery-5", "qq:100", "x", item)
        with self.assertRaisesRegex(BridgeError, "尚未获得"):
            pending.send(None)


if __name__ == "__main__":
    unittest.main()
