"""Private browser transport and authorized QQ delivery for platform subscriptions."""
from __future__ import annotations

import inspect
import json
import math
import os
import re
import secrets
import socket
import struct
from typing import Any, Callable, Mapping, Protocol

from chat_social_runtime import Activity, SocialError, parse_qq_destination


MAX_RPC_REQUEST_BYTES = 256 * 1024
MAX_RPC_RESPONSE_BYTES = 6 * 1024 * 1024
MAX_RPC_METHOD = 64
MAX_DELIVERY_TEXT = 12_000


class BridgeError(SocialError):
    """A bounded transport or account-bridge failure."""


class BrowserTransport(Protocol):
    def request(self, method: str, params: Mapping[str, Any]) -> Mapping[str, Any]: ...


def _identifier(value: Any, label: str, limit: int = 128) -> str:
    if not isinstance(value, str) or not re.fullmatch(rf"[A-Za-z0-9_.:-]{{1,{limit}}}", value):
        raise BridgeError("bridge_invalid", f"社交{label}格式无效。")
    return value


def _json_mapping(value: Any, limit: int, code: str, message: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise BridgeError(code, message)
    try:
        encoded = json.dumps(dict(value), ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise BridgeError(code, message) from exc
    try:
        encoded_bytes = encoded.encode("utf-8")
    except UnicodeError as exc:
        raise BridgeError(code, message) from exc
    if len(encoded_bytes) > limit:
        raise BridgeError(code, message)
    try:
        result = json.loads(encoded)
    except ValueError as exc:
        raise BridgeError(code, message) from exc
    return result if isinstance(result, dict) else {}


class UnixJsonRpcTransport:
    """Bounded one-request-per-connection JSON-RPC over a private Unix socket."""

    def __init__(self, socket_path: str | os.PathLike[str], timeout: float = 10.0,
                 expected_uid: int | None = None):
        path = os.fspath(socket_path)
        try:
            path_bytes = path.encode("utf-8")
            timeout_value = float(timeout)
        except (AttributeError, TypeError, ValueError, UnicodeError, OverflowError) as exc:
            raise BridgeError("bridge_invalid", "浏览器桥接参数无效。") from exc
        if (not os.path.isabs(path) or len(path_bytes) > 100
                or any(ord(char) < 32 for char in path) or not math.isfinite(timeout_value)):
            raise BridgeError("bridge_invalid", "浏览器桥接 socket 路径无效。")
        self.socket_path = path
        self.timeout = max(0.1, min(timeout_value, 60.0))
        self.expected_uid = expected_uid

    def request(self, method: str, params: Mapping[str, Any]) -> Mapping[str, Any]:
        _identifier(method, "方法", MAX_RPC_METHOD)
        request_id = secrets.token_hex(16)
        body = {"id": request_id, "method": method, "params": dict(params)}
        try:
            encoded = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
        except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
            raise BridgeError("browser_request_invalid", "浏览器请求格式无效。") from exc
        if len(encoded) > MAX_RPC_REQUEST_BYTES:
            raise BridgeError("browser_request_too_large", "浏览器请求过大。")
        if not hasattr(socket, "AF_UNIX"):
            raise BridgeError("browser_unavailable", "当前系统没有私有浏览器 socket。")
        public_request_started = False
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(self.timeout)
                connection.connect(self.socket_path)
                if self.expected_uid is not None:
                    if not hasattr(socket, "SO_PEERCRED"):
                        raise BridgeError("browser_identity", "无法验证浏览器服务身份。")
                    peer = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                    if len(peer) != struct.calcsize("3i") or struct.unpack("3i", peer)[1] != self.expected_uid:
                        raise BridgeError("browser_identity", "浏览器服务身份校验失败。")
                public_request_started = method == "action" and params.get("platform") == "bilibili" and params.get("name") in ("comment", "share", "mention")
                connection.sendall(encoded)
                response = bytearray()
                while len(response) < MAX_RPC_RESPONSE_BYTES:
                    chunk = connection.recv(min(64 * 1024, MAX_RPC_RESPONSE_BYTES - len(response)))
                    if not chunk:
                        break
                    response.extend(chunk)
                    if b"\n" in chunk:
                        break
        except (OSError, ValueError) as exc:
            if public_request_started:
                raise BridgeError("publication_uncertain", "浏览器请求已发出，等待核对发布回执。") from exc
            raise BridgeError("browser_unavailable", "浏览器桥接暂时不可用。") from exc
        if not response or len(response) > MAX_RPC_RESPONSE_BYTES or b"\n" not in response:
            raise BridgeError("browser_response_invalid", "浏览器没有返回有效结果。")
        line, trailing = bytes(response).split(b"\n", 1)
        if trailing:
            raise BridgeError("browser_response_invalid", "浏览器返回了多余数据。")
        try:
            result = json.loads(line.decode("utf-8"))
        except (UnicodeError, ValueError) as exc:
            raise BridgeError("browser_response_invalid", "浏览器返回格式无效。") from exc
        envelope = _json_mapping(result, MAX_RPC_RESPONSE_BYTES, "browser_response_invalid", "浏览器返回格式无效。")
        if envelope.get("id") != request_id:
            raise BridgeError("browser_response_invalid", "浏览器返回的请求编号不匹配。")
        return envelope


class BrowserRpcBridge:
    """Adapt the private browser RPC envelope to ``SocialRuntime.BrowserBridge``."""

    def __init__(self, transport: BrowserTransport):
        self.transport = transport

    @staticmethod
    def _platform(platform: str) -> str:
        if platform not in {"x", "bilibili"}:
            raise BridgeError("platform_invalid", "不支持此社交平台。")
        return platform

    def _request(self, method: str, platform: str, account: str, **params: Any) -> dict[str, Any]:
        self._platform(platform)
        _identifier(account, "账号")
        _identifier(method, "方法", MAX_RPC_METHOD)
        payload = {"platform": platform, "accountId": account, **params}
        payload = _json_mapping(payload, MAX_RPC_REQUEST_BYTES,
                                "browser_request_invalid", "浏览器请求过大或格式无效。")
        result = self.transport.request(method, payload)
        envelope = _json_mapping(result, MAX_RPC_RESPONSE_BYTES,
                                 "browser_response_invalid", "浏览器返回格式无效。")
        if envelope.get("ok") is not True:
            error = envelope.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            messages = {"login_required": "请重新完成平台网页登录。", "website_stale_frame": "登录画面已变化，请刷新画面。",
                        "browser_login_busy": "另一份登录画面正在使用浏览器。", "browser_unavailable": "浏览器暂时不可用。",
                        "feed_unavailable": "已登录的平台动态暂时不可读。", "browser_identity": "无法验证浏览器身份。",
                        "material_unavailable": "平台暂时没有可读的内容材料。",
                        "publication_unavailable": "平台暂不能准备这次发布。", "browser_request": "浏览器请求无效。",
                        "action_unavailable": "平台不支持此操作。",
                        "publication_uncertain": "等待核对平台发布回执。", "publication_rejected": "平台拒绝了这次发布。",
                        "publication_conflict": "请求编号已用于其他内容。"}
            if isinstance(code, str) and code in messages:
                raise BridgeError(code, messages[code])
            raise BridgeError("browser_request_failed", "浏览器没有确认操作完成。")
        data = envelope.get("result")
        return _json_mapping(data, MAX_RPC_RESPONSE_BYTES,
                             "browser_response_invalid", "浏览器返回的数据格式无效。")

    def login(self, platform: str, account: str) -> Mapping[str, Any]:
        return self._request("login", platform, account)

    def login_view(self, platform: str, account: str, action=None) -> dict[str, Any]:
        if action is None:
            data = self._request("loginFrame", platform, account)
        else:
            if not isinstance(action, dict) or action.get("type") not in ("click", "text", "key", "scroll"):
                raise BridgeError("browser_request_invalid", "登录操作格式无效。")
            data = self._request("loginInput", platform, account, input=action)
        image, frame = data.get("image"), data.get("frameId")
        if (data.get("width") != 960 or data.get("height") != 720 or not isinstance(frame, str)
                or not re.fullmatch(r"[0-9a-f]{32}", frame) or not isinstance(image, str)
                or len(image) > 4 * 1024 * 1024 or not image.startswith("data:image/png;base64,iVBORw0KGgo")):
            raise BridgeError("browser_response_invalid", "登录画面无效。")
        return {"width": 960, "height": 720, "frameId": frame, "image": image}

    def refresh(self, platform: str, account: str, session_id: str) -> Mapping[str, Any]:
        _identifier(session_id, "会话")
        return self._request("refresh", platform, account, sessionId=session_id)

    def snapshot(self, platform: str, account: str, session_id: str) -> Mapping[str, Any]:
        _identifier(session_id, "会话")
        return self._request("snapshot", platform, account, sessionId=session_id)

    def action(self, platform: str, account: str, session_id: str, name: str,
               payload: Mapping[str, Any]) -> Mapping[str, Any]:
        _identifier(session_id, "会话")
        _identifier(name, "操作", 64)
        data = _json_mapping(payload, MAX_RPC_REQUEST_BYTES,
                             "browser_request_invalid", "浏览器操作参数无效。")
        request_id = data.get("requestId")
        if request_id is not None:
            _identifier(request_id, "操作请求", 192)
        try:
            return self._request("action", platform, account, sessionId=session_id, name=name, payload=data)
        except BridgeError as exc:
            if platform == "bilibili" and name in ("comment", "share", "mention") and exc.code in (
                    "browser_response_invalid", "browser_request_failed"):
                raise BridgeError("publication_uncertain", "浏览器未返回可识别的发布回执。") from exc
            raise

    def material(self, platform: str, account: str, session_id: str,
                 item_id: str) -> Mapping[str, Any]:
        _identifier(session_id, "会话")
        _identifier(item_id, "活动", 128)
        return self._request("material", platform, account, sessionId=session_id, itemId=item_id)


def _bridge_text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    try:
        value.encode("utf-8")
    except UnicodeError as exc:
        raise BridgeError("activity_invalid", "社交活动包含无效文本。") from exc
    return value[:limit]


def render_activity(item: Activity) -> str:
    """Render bounded, source-labelled material for the QQ main account."""
    if not isinstance(item, Activity):
        raise BridgeError("activity_invalid", "社交活动格式无效。")
    platform_name = "X" if item.platform == "x" else "哔哩哔哩"
    payload = item.payload if isinstance(item.payload, Mapping) else {}
    summary = _bridge_text(payload.get("summary"), 4000)
    title = _bridge_text(item.title, 240)
    author = _bridge_text(item.author, 128)
    body = _bridge_text(item.text, 4000)
    url = _bridge_text(item.url, 2048)
    lines = [f"[{platform_name}] {title or author or '新动态'}"]
    if summary:
        lines.append(summary)
    elif body:
        lines.append(body)
    if author:
        lines.append(f"作者：{author}")
    if url:
        lines.append(url)
    rendered = "\n".join(lines)
    try:
        rendered.encode("utf-8")
    except UnicodeError as exc:
        raise BridgeError("activity_invalid", "社交活动包含无效文本。") from exc
    return rendered[:MAX_DELIVERY_TEXT]


class QQDeliveryBridge:
    """Use an explicitly authorized async QQ sender for durable outbox rows.

    ``identity`` returns a mapping containing the online bot ``accountId`` and
    ``phase``.  ``main_account`` identifies the authorized private recipient,
    which may be different from the online bot account.  ``authorize`` must
    recheck the bot's current contact grant before each send.  ``send`` receives
    ``kind``, ``target``, bounded text and the stable delivery key.  Group
    delivery requires an explicit opt-in.  The sender must make the key
    idempotent across its own retries.
    """

    def __init__(self, identity: Callable[[], Any], send: Callable[[str, str, str, str], Any],
                 main_account: str | None = None, allow_group_targets: bool = False,
                 authorize: Callable[[str, str], Any] | None = None):
        self.identity = identity
        self.send = send
        self.main_account = main_account
        self.allow_group_targets = allow_group_targets
        self.authorize = authorize

    async def __call__(self, delivery_id: str, destination: str, platform: str, item: Activity) -> Mapping[str, Any]:
        if platform not in {"x", "bilibili"}:
            raise BridgeError("platform_invalid", "不支持此社交平台。")
        _identifier(delivery_id, "投递", 192)
        try:
            kind, target = parse_qq_destination(destination)
        except SocialError as exc:
            raise BridgeError(exc.code, exc.message) from exc
        state = self.identity()
        if inspect.isawaitable(state):
            state = await state
        if not isinstance(state, Mapping) or state.get("phase") != "online" or not _safe_qq_id(state.get("accountId")):
            raise BridgeError("qq_offline", "QQ 主账号当前不在线。")
        account_id = state["accountId"]
        expected = self.main_account or state.get("mainAccountId")
        if not _safe_qq_id(expected):
            raise BridgeError("bridge_invalid", "QQ 主号目标标识无效。")
        if kind == "private" and target != expected:
            raise BridgeError("destination_not_main", "投递目标不是配置的 QQ 主号。")
        if kind == "group" and not self.allow_group_targets:
            raise BridgeError("destination_not_main", "QQ 社交投递默认只允许主账号私聊。")
        if self.authorize is None:
            raise BridgeError("destination_unauthorized", "QQ 投递目标尚未获得当前机器人授权。")
        authorized = self.authorize(kind, target)
        if inspect.isawaitable(authorized):
            authorized = await authorized
        if authorized is not True:
            raise BridgeError("destination_unauthorized", "QQ 投递目标尚未获得当前机器人授权。")
        text = render_activity(item)
        receipt = self.send(kind, target, text, delivery_id)
        if inspect.isawaitable(receipt):
            receipt = await receipt
        if not isinstance(receipt, Mapping) or receipt.get("ok") is not True:
            raise BridgeError("delivery_unconfirmed", "QQ 没有确认消息已送达。")
        message_id = receipt.get("messageId")
        if not isinstance(message_id, (str, int)) or not str(message_id):
            raise BridgeError("delivery_unconfirmed", "QQ 没有返回可核对的消息编号。")
        return {"ok": True, "messageId": str(message_id), "deliveryId": delivery_id}


def _safe_qq_id(value: Any) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[1-9][0-9]{0,19}", value))
