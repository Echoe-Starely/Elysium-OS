"""Render a public URL over the native browser's disposable-profile channel."""
import asyncio
import json
import re
import socket
import struct


SOCKET = "/var/run/elysium-chat/browser/control.sock"
MAX_PACKET = 8 * 1024 * 1024


async def render(url, web):
    url = web.public_url(url)
    if not url:
        raise web.WebError("web_source", "请提供公开网页链接。")
    async def receive():
        reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(SOCKET), 3)
        try:
            peer = writer.get_extra_info("socket").getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            if struct.unpack("3i", peer)[1] != 10003:
                raise ValueError()
            packet = json.dumps({"Operation": {"id": 1, "request": {"Render": {"url": url}}}}).encode()
            writer.write(b"R" + struct.pack("!I", len(packet)) + packet)
            await writer.drain()
            size, = struct.unpack("!I", await reader.readexactly(4))
            if not 0 < size <= MAX_PACKET:
                raise ValueError()
            answer = json.loads(await reader.readexactly(size))
            if not isinstance(answer, dict) or answer.get("id") != 1:
                raise ValueError()
            return answer["result"]["Ok"]["Page"]
        finally:
            writer.close()

    try:
        page = await asyncio.wait_for(receive(), 55)
        final = web.public_url(page["url"])
        html = page["html"]
        if not final or not isinstance(html, str) or len(html) > 4 * 1024 * 1024:
            raise ValueError()
        if re.search(r'chrome://global/skin/aboutNetError\.css|data-l10n-id=["\x27](?:neterror|certerror)-', html[:12000], re.I):
            raise ValueError()
        parser = web.PageText()
        parser.feed(html)
        parser.close()
    except (OSError, AttributeError, KeyError, ValueError, TypeError, RecursionError, struct.error,
            asyncio.IncompleteReadError, asyncio.TimeoutError, AssertionError):
        raise web.WebError("browser_unavailable", "隔离浏览器尚未返回可读取的网页。") from None
    body = "\n".join(" ".join(line.split()) for line in "".join(parser.body).splitlines() if line.strip())
    if not body:
        raise web.WebError("web_empty", "网页没有可读的正文。")
    return {"url": final, "title": "".join(parser.title).strip()[:160], "content": body[:web.MAX_CHARS],
            "truncated": len(body) > web.MAX_CHARS}
