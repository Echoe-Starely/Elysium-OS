"""Offline contract checks for the reusable public browser boundary."""
import importlib.util
import json
import struct
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch


SOURCE = Path(__file__).resolve().parents[1] / "platform/openwrt/package/elysiumd/files/chat_web.py"
SPEC = importlib.util.spec_from_file_location("chat_web_contract", SOURCE)
web = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(web)
SPEC = importlib.util.spec_from_file_location("chat_browser", SOURCE.with_name("chat_browser.py"))
browser = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(browser)


class ChatWebContractTests(unittest.TestCase):
    def test_public_url_and_address_reject_private_or_credentialed_targets(self):
        self.assertEqual(web.public_url("https://www.example.com:443/article#part"), "https://www.example.com/article")
        self.assertIsNone(web.public_url("https://www.example.com/token" + "-secret", "-secret"))
        for address in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "192.168.1.1"):
            self.assertFalse(web.public_address(address), address)

    def test_latest_links_are_limited_to_the_current_user_message(self):
        link = "https://www.example.com/article"
        messages = [
            {"role": "user", "content": "旧消息 " + link},
            {"role": "user", "content": [{"type": "text", "text": "请看 " + link},
                                               {"type": "image_url", "image_url": {"url": "https://other.example/image"}}]},
        ]
        self.assertEqual(web.latest_links(messages, "private-key"), {link})

    def test_latest_links_do_not_return_embedded_credentials(self):
        messages = [{"role": "user", "content": "https://example.com/private-key"}]
        self.assertEqual(web.latest_links(messages, "private-key"), set())


class PublicBrowserTests(unittest.IsolatedAsyncioTestCase):
    async def test_empty_direct_page_uses_disposable_native_browser(self):
        url = "https://example.com/article"
        writer, reader = MagicMock(), MagicMock()
        writer.drain = AsyncMock()
        writer.get_extra_info.return_value.getsockopt.return_value = struct.pack("3i", 14, 10003, 10001)
        page = {"url": url, "html": "<title>工艺</title><p>页面渲染后可见的正文</p>"}
        body = json.dumps({"id": 1, "result": {"Ok": {"Page": page}}}).encode()
        reader.readexactly = AsyncMock(side_effect=[struct.pack("!I", len(body)), body])
        model = {"baseUrl": "https://example.invalid"}
        with patch.object(browser.asyncio, "open_unix_connection", AsyncMock(return_value=(reader, writer)), create=True), \
             patch.object(browser.socket, "SO_PEERCRED", 17, create=True), \
             patch.object(web, "read_page", AsyncMock(side_effect=web.WebError("web_empty", "fixture"))):
            result = await web.run_tool("web_fetch", {"url": url}, {"readWebPages": True}, model,
                                        {url}, AsyncMock(), read_site=lambda address, _signed: browser.render(address, web))
        self.assertEqual(result["url"], url)
        self.assertIn("页面渲染后可见的正文", result["content"])
        self.assertEqual(result["title"], "工艺")
        packet, = writer.write.call_args.args
        self.assertEqual(packet[:1], b"R")
        self.assertEqual(json.loads(packet[5:])["Operation"]["request"], {"Render": {"url": url}})
        writer.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
