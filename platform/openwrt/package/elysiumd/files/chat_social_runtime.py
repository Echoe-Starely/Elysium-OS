"""Persistent browser-backed social activity runtime.

The runtime deliberately keeps platform parsing and browser transport separate
from QQ delivery.  A browser implementation only has to implement
``BrowserBridge``.  X and Bilibili adapters consume a bounded HTML/JSON
snapshot, which makes the scheduler restartable and easy to test offline.
"""
from __future__ import annotations

import base64
import binascii
import ctypes
import ctypes.util
import hashlib
import hmac
import html
import inspect
import json
import math
import os
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass, replace
from itertools import islice
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Protocol


MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024
MAX_ITEM_TEXT = 12_000
MAX_ITEMS = 100
OBSERVATION_BATCH = 20
FRAME_RECLAIM_BATCH = 4
TRANSIENT_READ_ERRORS = {"browser_unavailable", "feed_unavailable", "material_unavailable"}
PUBLIC_ACTIONS = ("comment", "share", "mention")
PUBLIC_RETRY_ERRORS = {"browser_unavailable", "browser_login_busy", "publication_unavailable", "quiet_hours"}
REFRESHABLE_READ_ERRORS = TRANSIENT_READ_ERRORS | {"browser_request_failed", "browser_session_invalid"}
MAX_RETRIES = 8
MAX_MATERIAL_BYTES = 4 * 1024 * 1024
MAX_CREDENTIAL_BYTES = 128 * 1024
MAX_SUBTITLE_CUES = 800
MAX_FRAME_EVIDENCE = 24
MAX_FRAME_JPEG_BYTES = 256 * 1024
MAX_COMMENT_ENTRIES = 48
MAX_THREAD_ENTRIES = 80
MAX_SOURCE_URLS = 24
MAX_PAYLOAD_BYTES = MAX_MATERIAL_BYTES + 64 * 1024


class SocialError(Exception):
    """A bounded, user-facing social runtime error."""

    def __init__(self, code: str, message: str):
        self.code = code
        self.message = message
        super().__init__(message)


class QuotaExceeded(SocialError):
    """The configured daily budget has been consumed."""

    def __init__(self, kind: str):
        super().__init__("quota_exceeded", f"社交任务配额已用尽：{kind}。")


class BrowserBridge(Protocol):
    """Small transport boundary implemented by the isolated browser worker."""

    def login(self, platform: str, account: str) -> Mapping[str, Any]: ...

    def refresh(self, platform: str, account: str, session_id: str) -> Mapping[str, Any]: ...

    def snapshot(self, platform: str, account: str, session_id: str) -> Mapping[str, Any]: ...

    def action(self, platform: str, account: str, session_id: str, name: str,
               payload: Mapping[str, Any]) -> Mapping[str, Any]:
        """Perform an action and honor payload.requestId as an idempotency key."""
        ...

    def material(self, platform: str, account: str, session_id: str,
                 item_id: str) -> Mapping[str, Any]: ...


class ModelBridge(Protocol):
    """Bounded model boundary used after a browser snapshot is parsed."""

    def select(self, platform: str, items: list[Activity], interest: str) -> Iterable[str]: ...

    def summarize(self, platform: str, item: Activity, interest: str) -> str: ...


class CredentialVault:
    """Encrypt browser session material with the OS-owned key.

    OpenWrt ships libsodium.  ``ctypes.util.find_library`` is used so the
    runtime also works across the soname changes between OpenWrt releases.
    """

    def __init__(self, key_path: str | os.PathLike[str]):
        self.key_path = Path(key_path)

    def _key(self, account: str, platform: str) -> bytes:
        try:
            key = bytes.fromhex(self.key_path.read_text(encoding="ascii").strip())
        except (OSError, UnicodeError, ValueError) as exc:
            raise SocialError("credential_key", "社交账号密钥不可用。") from exc
        if len(key) != 32 or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", account):
            raise SocialError("credential_key", "社交账号密钥格式无效。")
        try:
            identity = f"elysium/social/{platform}/v1\0{account}".encode("utf-8")
        except UnicodeError as exc:
            raise SocialError("credential_key", "社交账号密钥格式无效。") from exc
        return hmac.new(key, identity, hashlib.sha256).digest()

    def _sodium(self):
        path = ctypes.util.find_library("sodium")
        if not path:
            raise SocialError("credential_crypto", "系统未提供凭据加密组件。")
        try:
            sodium = ctypes.CDLL(path)
            if sodium.sodium_init() < 0:
                raise OSError()
            fn = sodium.crypto_secretbox_easy
            fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulonglong,
                           ctypes.c_void_p, ctypes.c_void_p]
            open_fn = sodium.crypto_secretbox_open_easy
            open_fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulonglong,
                                ctypes.c_void_p, ctypes.c_void_p]
            return sodium, fn, open_fn
        except (AttributeError, OSError) as exc:
            raise SocialError("credential_crypto", "系统未提供凭据加密组件。") from exc

    def seal(self, platform: str, account: str, value: Mapping[str, Any]) -> bytes:
        try:
            raw = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
            raise SocialError("credential_invalid", "社交登录凭据内容无效。") from exc
        if not raw or len(raw) + 40 > MAX_CREDENTIAL_BYTES:
            raise SocialError("credential_size", "社交登录凭据过大。")
        sodium, seal, _ = self._sodium()
        nonce = os.urandom(24)
        out = ctypes.create_string_buffer(len(raw) + 16)
        key = self._key(account, platform)
        source = ctypes.create_string_buffer(raw)
        if seal(out, source, len(raw), nonce, key) != 0:
            raise SocialError("credential_crypto", "社交登录凭据加密失败。")
        del sodium
        return nonce + out.raw

    def open(self, platform: str, account: str, value: bytes) -> dict[str, Any]:
        if not 40 <= len(value) <= MAX_CREDENTIAL_BYTES:
            raise SocialError("credential_invalid", "社交登录凭据已损坏。")
        sodium, _, open_fn = self._sodium()
        nonce, raw = value[:24], value[24:]
        out = ctypes.create_string_buffer(len(raw) - 16)
        key = self._key(account, platform)
        source = ctypes.create_string_buffer(raw)
        if open_fn(out, source, len(raw), nonce, key) != 0:
            raise SocialError("credential_invalid", "社交登录凭据校验失败。")
        del sodium
        try:
            result = json.loads(out.raw.decode("utf-8"))
        except (UnicodeError, ValueError) as exc:
            raise SocialError("credential_invalid", "社交登录凭据内容无效。") from exc
        if not isinstance(result, dict):
            raise SocialError("credential_invalid", "社交登录凭据内容无效。")
        return result


@dataclass(frozen=True)
class Activity:
    platform: str
    item_id: str
    author: str
    url: str
    title: str
    text: str
    published_at: int
    payload: dict[str, Any]

    def compact(self) -> dict[str, Any]:
        return {"platform": self.platform, "itemId": self.item_id, "author": self.author,
                "url": self.url, "title": self.title, "text": self.text,
                "publishedAt": self.published_at, "payload": self.payload}


def _text(value: Any, limit: int = MAX_ITEM_TEXT) -> str:
    if not isinstance(value, str):
        return ""
    try:
        value = re.sub(r"\s+", " ", html.unescape(value)).strip()
        value.encode("utf-8")
    except (UnicodeError, RecursionError):
        return ""
    return value[:limit]


def _label(value: Any, limit: int) -> str:
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return ""
        return _text(str(value), limit)
    return _text(value, limit)


def _url(value: Any) -> str:
    if not isinstance(value, str) or len(value) > 2048:
        return ""
    value = value.strip()
    return value if re.fullmatch(r"https?://[^\s<>\"']+", value) else ""


def parse_qq_destination(value: Any) -> tuple[str, str]:
    """Normalize the durable QQ destination used by sync and async bridges."""
    if not isinstance(value, str):
        raise SocialError("destination_invalid", "QQ 投递目标格式无效。")
    if any(ord(char) < 32 for char in value):
        raise SocialError("destination_invalid", "QQ 投递目标格式无效。")
    match = re.fullmatch(r"qq:(?:(private|group):)?([1-9][0-9]{0,19})", value.strip())
    if not match:
        raise SocialError("destination_invalid", "QQ 投递目标格式无效。")
    return match.group(1) or "private", match.group(2)


def _epoch(value: Any, fallback: Any = 0) -> int:
    """Bound browser timestamps before they reach SQLite or the scheduler."""
    try:
        number = int(float(value))
    except (TypeError, ValueError, OverflowError):
        try:
            number = int(float(fallback))
        except (TypeError, ValueError, OverflowError):
            number = 0
    return max(0, min(number, 4_102_444_800))


def _destination(value: Any) -> str:
    parse_qq_destination(value)
    return value.strip()


def _account_id(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value):
        raise SocialError("account_invalid", "社交账号标识无效。")
    return value


def _item_id(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value):
        raise SocialError("item_invalid", "社交活动标识无效。")
    return value


def _bilibili_uid(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", value):
        raise SocialError("action_invalid", "哔哩哔哩主号 UID 无效。")
    return value


def _execution_id(value: Any) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"exec:[0-9a-f]{32}", value):
        raise SocialError("job_invalid", "社交调度执行标识无效。")
    return value


def _job_payload(value: Any) -> tuple[dict[str, Any], str]:
    if not isinstance(value, Mapping):
        raise SocialError("job_invalid", "社交调度任务格式无效。")
    try:
        encoded = json.dumps(dict(value), ensure_ascii=False, separators=(",", ":"))
        encoded.encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise SocialError("job_invalid", "社交调度任务格式无效。") from exc
    if len(encoded.encode("utf-8")) > 256 * 1024:
        raise SocialError("job_invalid", "社交调度任务过大。")
    return dict(value), encoded


def _payload_json(value: Any) -> str:
    if not isinstance(value, Mapping):
        raise SocialError("item_invalid", "社交活动数据格式无效。")
    try:
        encoded = json.dumps(dict(value), ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise SocialError("item_invalid", "社交活动数据格式无效。") from exc
    try:
        encoded_bytes = encoded.encode("utf-8")
    except UnicodeError as exc:
        raise SocialError("item_invalid", "社交活动数据格式无效。") from exc
    if len(encoded_bytes) > MAX_PAYLOAD_BYTES:
        raise SocialError("item_invalid", "社交活动数据过大。")
    return encoded


def _quota_value(value: Any) -> int:
    try:
        quota = int(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise SocialError("quota_invalid", "社交任务配额无效。") from exc
    if not 0 <= quota <= 100_000:
        raise SocialError("quota_invalid", "社交任务配额无效。")
    return quota


def _material_url(value: Any) -> str:
    """Keep only browser-resolved HTTP(S) references in content material."""
    return _url(value)


def _number(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if 0 <= number <= 24 * 60 * 60 else None


def _cue(row: Any) -> dict[str, Any] | None:
    if not isinstance(row, Mapping):
        return None
    text = _text(row.get("text") or row.get("content"), 1000)
    if not text:
        return None
    start = _number(row.get("start") if row.get("start") is not None else row.get("from"))
    end = _number(row.get("end") if row.get("end") is not None else row.get("to"))
    result: dict[str, Any] = {"text": text}
    if start is not None:
        result["start"] = start
    if end is not None:
        result["end"] = max(start or 0, end)
    return result


def _subtitle_material(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, list):
        return None
    tracks = [track for track in value if isinstance(track, Mapping)]
    if not tracks:
        return None
    preferred = ("zh-CN", "zh", "ai-zh", "ai-en")
    selected = next((track for language in preferred
                     for track in tracks
                     if str(track.get("lan") or track.get("lang") or track.get("language") or "") == language), tracks[0])
    language = _text(selected.get("lan") or selected.get("lang") or selected.get("language"), 32)
    rows = selected.get("cues") or selected.get("body") or selected.get("segments")
    if not isinstance(rows, list):
        return None
    cues = list(islice((cue for row in rows if (cue := _cue(row))), MAX_SUBTITLE_CUES))
    return {"language": language, "cues": cues} if cues else None


def _frame_material(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    frames: list[dict[str, Any]] = []
    for row in value[:MAX_FRAME_EVIDENCE * 2]:
        if not isinstance(row, Mapping):
            continue
        frame = _BaseAdapter._bounded_frame(row)
        if frame:
            frames.append(frame)
        if len(frames) == MAX_FRAME_EVIDENCE:
            break
    return frames


def _source_urls(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    result: list[str] = []
    for candidate in value:
        source = _material_url(candidate.get("url") if isinstance(candidate, Mapping) else candidate)
        if source and source not in result:
            result.append(source)
        if len(result) == MAX_SOURCE_URLS:
            break
    return result


def _has_video_evidence(material: Mapping[str, Any]) -> bool:
    return bool(material.get("subtitles") or any(
        frame.get("description") or frame.get("dataUrl") for frame in material.get("frames", [])))


def _comment_material(value: Any) -> list[dict[str, Any]]:
    """Keep a small, source-labelled sample of public Bilibili comments."""
    if not isinstance(value, list):
        return []
    comments: list[dict[str, Any]] = []
    for row in value[:MAX_COMMENT_ENTRIES * 2]:
        if isinstance(row, Mapping):
            user = row.get("user")
            if isinstance(user, Mapping):
                author = user.get("name") or user.get("uname") or user.get("nickname")
            else:
                author = row.get("author") or row.get("uname") or row.get("nickname")
            text = _text(row.get("text") or row.get("content") or row.get("message"), 1000)
            ident = _text(row.get("id") or row.get("rpid") or row.get("commentId"), 128)
            likes = _label(row.get("likes") if row.get("likes") is not None else row.get("like"), 32)
        else:
            author, ident, likes, text = "", "", "", _text(row, 1000)
        if not text:
            continue
        entry = {"text": text}
        if author:
            entry["author"] = _text(author, 128)
        if ident:
            entry["id"] = ident
        if likes:
            entry["likes"] = likes
        comments.append(entry)
        if len(comments) >= MAX_COMMENT_ENTRIES:
            break
    return comments


def _related_posts(row: Mapping[str, Any]) -> dict[str, Any]:
    result = {}
    for key, alternate in (("quoted", "quotedPost"), ("reposted", "repostedPost")):
        post = row.get(key) or row.get(alternate)
        if isinstance(post, Mapping):
            fields = {"text": _text(post.get("text") or post.get("full_text"), 2000),
                      "url": _url(post.get("url")), "author": _text(post.get("author"), 128),
                      "id": _text(post.get("id") or post.get("itemId"), 128)}
            if fields["text"] or fields["url"]:
                result[key] = {name: value for name, value in fields.items() if value}
    return result


def _content_material(row: Mapping[str, Any], platform: str) -> dict[str, Any]:
    """Normalize bounded transcript, frame, thread and source evidence."""
    material: dict[str, Any] = {}
    subtitles = _subtitle_material(row.get("subtitles") or row.get("subtitleTracks"))
    if subtitles:
        material["subtitles"] = subtitles["cues"]
        if subtitles.get("language"):
            material["language"] = subtitles["language"]
    frames = _frame_material(row.get("frames") or row.get("frameEvidence"))
    if frames:
        material["frames"] = frames
    sources = _source_urls(row.get("sources") or row.get("sourceUrls"))
    if sources:
        material["sources"] = [{"url": source} for source in sources]
    if platform == "x":
        thread = row.get("thread") or row.get("conversation")
        if isinstance(thread, list):
            entries = []
            for index, entry in enumerate(thread[:MAX_THREAD_ENTRIES]):
                if isinstance(entry, Mapping):
                    text = _text(entry.get("text") or entry.get("full_text"), 1000)
                    ident = _text(entry.get("id") or entry.get("itemId"), 128)
                else:
                    text, ident = _text(entry, 1000), ""
                if text:
                    entries.append({"id": ident or f"thread-{index}", "text": text})
            if entries:
                material["thread"] = entries
        material.update(_related_posts(row))
    elif platform == "bilibili":
        comments = _comment_material(row.get("comments") or row.get("hotComments") or row.get("commentRows"))
        if comments:
            material["comments"] = comments
    return material


class PlatformAdapter(Protocol):
    platform: str

    def parse(self, snapshot: Mapping[str, Any]) -> list[Activity]: ...

    def action_payload(self, name: str, item: Activity, text: str = "",
                       main_uid: str | None = None) -> dict[str, Any]: ...

    def material(self, raw: Mapping[str, Any], item: Activity) -> dict[str, Any]: ...


class _BaseAdapter:
    platform = ""

    def _snapshot(self, snapshot: Mapping[str, Any]) -> Any:
        payload = snapshot.get("payload", snapshot)
        raw = payload.get("body") if isinstance(payload, Mapping) and "body" in payload else payload
        if isinstance(raw, (dict, list)):
            try:
                encoded = json.dumps(raw, ensure_ascii=False, separators=(",", ":"))
            except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
                raise SocialError("snapshot_invalid", "平台页面快照格式无效。") from exc
            try:
                encoded_bytes = encoded.encode("utf-8")
            except UnicodeError as exc:
                raise SocialError("snapshot_invalid", "平台页面快照格式无效。") from exc
            if len(encoded_bytes) > MAX_SNAPSHOT_BYTES:
                raise SocialError("snapshot_invalid", "平台页面快照过大或格式无效。")
            return raw
        if not isinstance(raw, str):
            raise SocialError("snapshot_invalid", "平台页面快照过大或格式无效。")
        try:
            snapshot_bytes = raw.encode("utf-8")
        except UnicodeError as exc:
            raise SocialError("snapshot_invalid", "平台页面快照格式无效。") from exc
        if len(snapshot_bytes) > MAX_SNAPSHOT_BYTES:
            raise SocialError("snapshot_invalid", "平台页面快照过大或格式无效。")
        return raw

    def _items_from_json(self, raw: Any) -> Iterable[Mapping[str, Any]]:
        if isinstance(raw, Mapping):
            for key in ("items", "data", "feed", "timeline", "cards"):
                rows = raw.get(key)
                if isinstance(rows, list):
                    return (row for row in rows if isinstance(row, Mapping))
            return (raw,)
        return (row for row in raw if isinstance(row, Mapping)) if isinstance(raw, list) else ()

    def _html_items(self, raw: str, id_attribute: str) -> Iterable[tuple[str, str, str]]:
        """Read only bounded article attributes and text from a browser snapshot."""
        for match in re.finditer(r"<article\b(?P<attrs>[^>]*)>(?P<body>.*?)</article>", raw, re.I | re.S):
            attrs = match.group("attrs")
            ident_match = re.search(rf"\b{re.escape(id_attribute)}\s*=\s*([\"'])(.*?)\1", attrs, re.I | re.S)
            if not ident_match:
                continue
            author_match = re.search(r"\bdata-author\s*=\s*([\"'])(.*?)\1", attrs, re.I | re.S)
            yield ident_match.group(2), author_match.group(2) if author_match else "", match.group("body")

    @staticmethod
    def _material_payload(raw: Mapping[str, Any]) -> Mapping[str, Any]:
        payload = raw.get("material", raw)
        if not isinstance(payload, Mapping):
            raise SocialError("material_invalid", "平台材料格式无效。")
        try:
            encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
            raise SocialError("material_invalid", "平台材料格式无效。") from exc
        try:
            encoded_bytes = encoded.encode("utf-8")
        except UnicodeError as exc:
            raise SocialError("material_invalid", "平台材料格式无效。") from exc
        if len(encoded_bytes) > MAX_MATERIAL_BYTES:
            raise SocialError("material_invalid", "平台材料超过离线读取上限。")
        return payload

    @staticmethod
    def _source(value: Any, fallback: str = "") -> dict[str, str]:
        if not isinstance(value, Mapping):
            return {}
        ident = _text(value.get("id") or value.get("sourceId"), 128)
        url = _url(value.get("url"))
        label = _text(value.get("label") or value.get("kind"), 64)
        if not ident and fallback:
            ident = fallback[:128]
        result = {"id": ident, "url": url, "kind": label}
        return {key: value for key, value in result.items() if value}

    @staticmethod
    def _bounded_frame(value: Any) -> dict[str, Any] | None:
        if not isinstance(value, Mapping):
            return None
        at = _number(value.get("at") if value.get("at") is not None
                     else value.get("timestamp") if value.get("timestamp") is not None
                     else value.get("time"))
        evidence = {
            "at": at,
            "url": _url(value.get("url") or value.get("src") or value.get("source")),
            "path": _text(value.get("path"), 512),
            "description": _text(value.get("description") or value.get("caption") or value.get("alt") or value.get("text"), 1000),
            "sha256": _text(value.get("sha256"), 128),
        }
        data = value.get("dataUrl")
        prefix = "data:image/jpeg;base64,"
        if isinstance(data, str) and data.startswith(prefix) and len(data) <= len(prefix) + 4 * ((MAX_FRAME_JPEG_BYTES + 2) // 3):
            try:
                raw = base64.b64decode(data[len(prefix):], validate=True)
            except (ValueError, binascii.Error):
                raw = b""
            if len(raw) <= MAX_FRAME_JPEG_BYTES and raw.startswith(b"\xff\xd8\xff") and raw.endswith(b"\xff\xd9"):
                evidence["dataUrl"] = data
        evidence = {key: value for key, value in evidence.items() if value not in (None, "")}
        return evidence or None


class XAdapter(_BaseAdapter):
    platform = "x"

    def parse(self, snapshot: Mapping[str, Any]) -> list[Activity]:
        raw = self._snapshot(snapshot)
        result: list[Activity] = []
        if isinstance(raw, str):
            # Browser snapshots expose stable data attributes even when X
            # changes its surrounding layout.
            for ident, author, markup in self._html_items(raw, "data-social-id"):
                body = _text(re.sub(r"<[^>]+>", " ", markup))
                if body:
                    result.append(Activity("x", ident[:128], _text(author, 128),
                                           _url(snapshot.get("url")), "", body,
                                           _epoch(snapshot.get("observedAt"), time.time()), {}))
        else:
            for row in self._items_from_json(raw):
                ident = _text(row.get("id") or row.get("id_str"), 128)
                body = _text(row.get("text") or row.get("full_text"))
                if not ident or not body:
                    continue
                payload = {"kind": _text(row.get("kind"), 64)}
                if payload["kind"] == "repost" and row.get("timelineContext"):
                    payload["timelineContext"] = _text(row["timelineContext"], 180)
                material = _content_material(row, "x")
                if material:
                    payload["material"] = material
                result.append(Activity("x", ident, _text(row.get("author") or row.get("username"), 128),
                                       _url(row.get("url") or snapshot.get("url")), _text(row.get("title"), 240),
                                       body, _epoch(row.get("publishedAt"), snapshot.get("observedAt") or time.time()),
                                       payload))
        return result[:MAX_ITEMS]

    def action_payload(self, name: str, item: Activity, text: str = "",
                       main_uid: str | None = None) -> dict[str, Any]:
        if name not in {"like", "bookmark", "reply", "share", "repost", "quote"}:
            raise SocialError("action_invalid", "X 不支持此操作。")
        payload = {"itemId": item.item_id, "url": item.url}
        if name in {"reply", "share", "quote"}:
            payload["text"] = _text(text, 280)
            if not payload["text"]:
                raise SocialError("action_invalid", "X 操作缺少正文。")
        return {"action": name, "item": payload}

    def material(self, raw: Mapping[str, Any], item: Activity) -> dict[str, Any]:
        payload = self._material_payload(raw)
        rows = payload.get("thread") or payload.get("replies") or []
        if not isinstance(rows, list):
            raise SocialError("material_invalid", "X 帖子线程材料格式无效。")
        thread: list[dict[str, Any]] = []
        seen: set[str] = set()
        if item.item_id and item.text:
            root = next((row for row in rows[:MAX_THREAD_ENTRIES] if isinstance(row, Mapping)
                         and row.get("id") == item.item_id and row.get("relation") == "root"
                         and _text(row.get("text"))), {})
            thread.append({"id": item.item_id, "author": item.author, "text": _text(root.get("text")) or item.text,
                           "relation": "root", "url": item.url})
            seen.add(item.item_id)
        for row in rows[:MAX_THREAD_ENTRIES]:
            if not isinstance(row, Mapping):
                continue
            ident = _text(row.get("id") or row.get("itemId"), 128)
            text = _text(row.get("text") or row.get("full_text"))
            if not ident or not text or ident in seen:
                continue
            seen.add(ident)
            entry = {
                "id": ident,
                "author": _text(row.get("author") or row.get("username"), 128),
                "text": text,
                "relation": _text(row.get("relation") or row.get("kind") or "reply", 32),
                "parentId": _text(row.get("parentId") or row.get("inReplyTo"), 128),
                "url": _url(row.get("url")),
            }
            thread.append({key: value for key, value in entry.items() if value not in ("", None)})
        source_rows = payload.get("sources") or []
        if not isinstance(source_rows, list):
            source_rows = []
        sources = [self._source(row, item.item_id) for row in source_rows[:MAX_SOURCE_URLS]
                   if isinstance(row, Mapping)]
        sources = [row for row in sources if row.get("id") or row.get("url")]
        result: dict[str, Any] = {"materialOnly": True, "thread": thread,
                                  "sources": sources[:MAX_SOURCE_URLS]}
        result.update(_related_posts(payload))
        return result


class BilibiliAdapter(_BaseAdapter):
    platform = "bilibili"

    def parse(self, snapshot: Mapping[str, Any]) -> list[Activity]:
        raw = self._snapshot(snapshot)
        result: list[Activity] = []
        if isinstance(raw, str):
            for ident, author, markup in self._html_items(raw, "data-video-id"):
                body = _text(re.sub(r"<[^>]+>", " ", markup))
                if body:
                    result.append(Activity("bilibili", ident[:128], _text(author, 128),
                                           _url(snapshot.get("url")), "", body,
                                           _epoch(snapshot.get("observedAt"), time.time()), {}))
        else:
            for row in self._items_from_json(raw):
                ident = _text(row.get("id") or row.get("bvid") or row.get("aid"), 128)
                title = _text(row.get("title"), 240)
                body = _text(row.get("description") or row.get("text") or title)
                if not ident or not body:
                    continue
                payload = {"duration": _label(row.get("duration"), 64), "part": _label(row.get("part"), 128)}
                material = _content_material(row, "bilibili")
                if material:
                    payload["material"] = material
                result.append(Activity("bilibili", ident, _text(row.get("author") or row.get("owner"), 128),
                                       _url(row.get("url") or snapshot.get("url")), title, body,
                                       _epoch(row.get("publishedAt") or row.get("pubdate"), snapshot.get("observedAt") or time.time()),
                                       payload))
        return result[:MAX_ITEMS]

    def action_payload(self, name: str, item: Activity, text: str = "",
                       main_uid: str | None = None) -> dict[str, Any]:
        if name not in {"watch", "like", "favorite", "comment", "share", "mention"}:
            raise SocialError("action_invalid", "哔哩哔哩不支持此操作。")
        payload = {"itemId": item.item_id, "url": item.url}
        if name in {"comment", "mention"}:
            payload["text"] = _text(text, 1000)
            if not payload["text"]:
                raise SocialError("action_invalid", "评论操作缺少正文。")
        if name == "mention":
            payload["targetUid"] = _bilibili_uid(main_uid)
        if name == "share" and text:
            payload["message"] = _text(text, 280)
        return {"action": name, "item": payload}

    def material(self, raw: Mapping[str, Any], item: Activity) -> dict[str, Any]:
        payload = self._material_payload(raw)
        subtitles: list[dict[str, Any]] = []
        language = _text(payload.get("language") or payload.get("lan"), 32)
        track_rows = payload.get("subtitleTracks") or payload.get("subtitles")
        track = None
        if isinstance(track_rows, list) and any(
                isinstance(row, Mapping) and isinstance(row.get("cues"), list) for row in track_rows):
            track = _subtitle_material(track_rows)
        if track:
            rows = track["cues"]
            language = track.get("language") or language
        else:
            rows = payload.get("subtitles") or payload.get("cues") or []
        if not isinstance(rows, list):
            raise SocialError("material_invalid", "哔哩哔哩字幕材料格式无效。")
        for row in rows[:MAX_SUBTITLE_CUES]:
            if not isinstance(row, Mapping):
                continue
            content = _text(row.get("content") or row.get("text") or row.get("body"), 2000)
            if not content:
                continue
            start = _number(row.get("start") if row.get("start") is not None
                            else row.get("from") if row.get("from") is not None
                            else row.get("startTime")) or 0.0
            end = _number(row.get("end") if row.get("end") is not None
                          else row.get("to") if row.get("to") is not None
                          else row.get("endTime")) or start
            end = max(start, end)
            subtitles.append({"start": start, "end": end, "text": content})
        frames: list[dict[str, Any]] = []
        frame_rows = payload.get("frames") or payload.get("images") or []
        if not isinstance(frame_rows, list):
            raise SocialError("material_invalid", "哔哩哔哩画面材料格式无效。")
        for row in frame_rows[:MAX_FRAME_EVIDENCE]:
            frame = self._bounded_frame(row)
            if frame:
                frames.append(frame)
        comments = _comment_material(payload.get("comments") or payload.get("hotComments")
                                     or payload.get("commentRows"))
        pages = payload.get("pages")
        all_pages = []
        if isinstance(pages, list):
            for page in pages[:20]:
                if not isinstance(page, Mapping):
                    continue
                number = page.get("page") or page.get("id")
                try:
                    number = int(number)
                except (TypeError, ValueError):
                    continue
                all_pages.append({"page": number, "part": _text(page.get("part") or page.get("title"), 240)})
        selected_pages = all_pages
        requested_page = payload.get("page")
        if requested_page is not None:
            try:
                requested_page = int(requested_page)
            except (TypeError, ValueError):
                raise SocialError("material_invalid", "哔哩哔哩分 P 参数无效。")
            selected_pages = [page for page in all_pages if page["page"] == requested_page]
            if all_pages and not selected_pages:
                raise SocialError("material_invalid", "哔哩哔哩指定分 P 不存在。")
        else:
            sample_pages = payload.get("samplePages")
            if sample_pages is not None:
                try:
                    sample_pages = int(sample_pages)
                except (TypeError, ValueError):
                    raise SocialError("material_invalid", "哔哩哔哩采样分 P 参数无效。")
                if not 1 <= sample_pages <= 20:
                    raise SocialError("material_invalid", "哔哩哔哩采样分 P 必须在 1 到 20 之间。")
                if sample_pages < len(all_pages):
                    selected_pages = [all_pages[index * len(all_pages) // sample_pages]
                                      for index in range(sample_pages)]
        source_rows = payload.get("sources") or []
        if not isinstance(source_rows, list):
            source_rows = []
        sources = [self._source(row, item.item_id) for row in source_rows[:MAX_SOURCE_URLS]
                   if isinstance(row, Mapping)]
        sources = [row for row in sources if row.get("id") or row.get("url")]
        result: dict[str, Any] = {"materialOnly": True, "subtitles": subtitles, "frames": frames,
                                  "sources": sources[:MAX_SOURCE_URLS]}
        if comments:
            result["comments"] = comments
        if language:
            result["language"] = language
        if selected_pages:
            result["pages"] = selected_pages
        return result


ADAPTERS: dict[str, PlatformAdapter] = {"x": XAdapter(), "bilibili": BilibiliAdapter()}


class SocialStore:
    """SQLite state for accounts, activity de-duplication and durable outbox."""

    def __init__(self, db: sqlite3.Connection, vault: CredentialVault | None = None, *, local_calendar=False):
        self.db = db
        self.vault = vault
        self.local_calendar = local_calendar
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS social_accounts(
              platform TEXT NOT NULL, account_id TEXT NOT NULL, handle TEXT NOT NULL,
              state TEXT NOT NULL, credential BLOB NOT NULL, updated_at INTEGER NOT NULL,
              PRIMARY KEY(platform, account_id));
            CREATE TABLE IF NOT EXISTS social_items(
              platform TEXT NOT NULL, account_id TEXT NOT NULL, item_id TEXT NOT NULL,
              author TEXT NOT NULL, url TEXT NOT NULL, title TEXT NOT NULL, text TEXT NOT NULL,
              published_at INTEGER NOT NULL, payload TEXT NOT NULL, first_seen INTEGER NOT NULL,
              PRIMARY KEY(platform, account_id, item_id));
            CREATE TABLE IF NOT EXISTS social_outbox(
              platform TEXT NOT NULL, account_id TEXT NOT NULL, item_id TEXT NOT NULL,
              destination TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL,
              next_at INTEGER NOT NULL, last_error TEXT NOT NULL DEFAULT '', delivered_at INTEGER,
              PRIMARY KEY(platform, account_id, item_id, destination));
            CREATE TABLE IF NOT EXISTS social_jobs(
              id TEXT PRIMARY KEY, platform TEXT NOT NULL, account_id TEXT NOT NULL,
              kind TEXT NOT NULL, payload TEXT NOT NULL, status TEXT NOT NULL,
              attempts INTEGER NOT NULL, next_at INTEGER NOT NULL, last_error TEXT NOT NULL DEFAULT '');
            CREATE TABLE IF NOT EXISTS social_quota(
              day TEXT NOT NULL, platform TEXT NOT NULL, account_id TEXT NOT NULL,
              kind TEXT NOT NULL, used INTEGER NOT NULL, quota INTEGER NOT NULL,
              updated_at INTEGER NOT NULL,
              PRIMARY KEY(day, platform, account_id, kind));
            CREATE TABLE IF NOT EXISTS social_quota_reservations(
              reservation_id TEXT PRIMARY KEY, day TEXT NOT NULL,
              platform TEXT NOT NULL, account_id TEXT NOT NULL, kind TEXT NOT NULL,
              created_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS social_feedback(
              platform TEXT NOT NULL, account_id TEXT NOT NULL, item_id TEXT NOT NULL,
              destination TEXT NOT NULL, decision TEXT NOT NULL, reason TEXT NOT NULL,
              created_at INTEGER NOT NULL,
              PRIMARY KEY(platform, account_id, item_id, destination));
            CREATE TABLE IF NOT EXISTS social_skipped(
              platform TEXT NOT NULL, account_id TEXT NOT NULL, item_id TEXT NOT NULL,
              destination TEXT NOT NULL, criteria TEXT NOT NULL,
              PRIMARY KEY(platform, account_id, item_id, destination));
            CREATE TABLE IF NOT EXISTS social_candidates(
              platform TEXT NOT NULL, account_id TEXT NOT NULL, item_id TEXT NOT NULL,
              destination TEXT NOT NULL, selected_for TEXT NOT NULL DEFAULT '',
              retry_at INTEGER NOT NULL DEFAULT 0,
              PRIMARY KEY(platform, account_id, item_id, destination));
            CREATE INDEX IF NOT EXISTS social_candidates_due
              ON social_candidates(platform,account_id,destination,retry_at);
            CREATE INDEX IF NOT EXISTS social_frame_draft_jobs
              ON social_jobs(account_id,CASE WHEN json_valid(payload) THEN json_extract(payload,'$.itemId') END)
              WHERE platform='bilibili' AND kind IN ('auto_action','debrief')
                AND (status IN ('queued','running') OR (status='failed' AND last_error='platform_paused'));
            CREATE TABLE IF NOT EXISTS social_frame_reviews(
              account_id TEXT NOT NULL, item_id TEXT NOT NULL, UNIQUE(account_id,item_id));
            CREATE TABLE IF NOT EXISTS social_frame_migration(
              id INTEGER PRIMARY KEY CHECK(id=1), last_row INTEGER NOT NULL, end_row INTEGER NOT NULL);
            INSERT OR IGNORE INTO social_frame_migration SELECT 1,0,coalesce(max(rowid),0) FROM social_items;
            CREATE TRIGGER IF NOT EXISTS social_frame_delivered AFTER UPDATE OF status ON social_outbox
              WHEN NEW.platform='bilibili' AND NEW.status='delivered' AND OLD.status<>NEW.status
              BEGIN
                INSERT OR IGNORE INTO social_frame_reviews VALUES(NEW.account_id,NEW.item_id);
              END;
            CREATE TRIGGER IF NOT EXISTS social_frame_job_changed AFTER UPDATE OF payload,status ON social_jobs
              WHEN NEW.platform='bilibili' AND NEW.kind IN ('auto_action','debrief')
                AND CASE WHEN json_valid(NEW.payload) THEN json_type(NEW.payload,'$.itemId') END='text'
                AND (NEW.status IN ('done','failed','cancelled')
                     OR (CASE WHEN json_valid(OLD.payload) THEN json_type(OLD.payload,'$.text') END IS NULL
                         AND CASE WHEN json_valid(NEW.payload) THEN json_type(NEW.payload,'$.text') END='text'))
              BEGIN
                INSERT OR IGNORE INTO social_frame_reviews VALUES(NEW.account_id,json_extract(NEW.payload,'$.itemId'));
              END;
            CREATE TRIGGER IF NOT EXISTS social_frame_candidate_removed AFTER DELETE ON social_candidates
              WHEN OLD.platform='bilibili' AND EXISTS (SELECT 1 FROM social_outbox WHERE platform='bilibili'
                AND account_id=OLD.account_id AND item_id=OLD.item_id AND status='delivered')
              BEGIN
                INSERT OR IGNORE INTO social_frame_reviews VALUES(OLD.account_id,OLD.item_id);
              END;
            """
        )
        self.db.commit()

    def reclaim_video_frames(self) -> None:
        """Visit one batch of old rows and one batch of new receipts or completed drafts."""
        db = self.db
        with db:
            last, end = db.execute("SELECT last_row,end_row FROM social_frame_migration WHERE id=1").fetchone()
            if last < end:
                rows = db.execute("""SELECT rowid,platform,account_id,item_id FROM social_items
                    WHERE rowid>? AND rowid<=? ORDER BY rowid LIMIT ?""", (last, end, FRAME_RECLAIM_BATCH)).fetchall()
                db.executemany("INSERT OR IGNORE INTO social_frame_reviews VALUES(?,?)",
                               [(account, item) for _, platform, account, item in rows if platform == "bilibili"])
                last = rows[-1][0] if len(rows) == FRAME_RECLAIM_BATCH else end
                db.execute("UPDATE social_frame_migration SET last_row=? WHERE id=1", (last,))
            reviews = db.execute("SELECT account_id,item_id FROM social_frame_reviews ORDER BY rowid LIMIT ?",
                                 (FRAME_RECLAIM_BATCH,)).fetchall()
            for key in reviews:
                db.execute("DELETE FROM social_frame_reviews WHERE account_id=? AND item_id=?", key)
                self._release_video_frames(*key)

    def _release_video_frames(self, account: str, item_id: str) -> None:
        # A recoverable job with an unreadable target cannot yet rule out this
        # video. Leave it at the back of the review queue until the job recovers.
        unknown_target = self.db.execute("""SELECT 1 FROM social_jobs WHERE platform='bilibili'
            AND kind IN ('auto_action','debrief') AND account_id=?
            AND (status IN ('queued','running') OR (status='failed' AND last_error='platform_paused'))
            AND CASE WHEN json_valid(payload) THEN json_extract(payload,'$.itemId') END IS NULL LIMIT 1""",
                                         (account,)).fetchone()
        if unknown_target:
            self.db.execute("INSERT OR IGNORE INTO social_frame_reviews VALUES(?,?)", (account, item_id))
            return
        row = self.db.execute("""SELECT payload FROM social_items WHERE platform='bilibili' AND account_id=:account
            AND item_id=:item AND EXISTS (SELECT 1 FROM social_outbox WHERE platform='bilibili' AND account_id=:account
                AND item_id=:item AND status='delivered')
            AND NOT EXISTS (SELECT 1 FROM social_outbox WHERE platform='bilibili' AND account_id=:account
                AND item_id=:item AND status<>'delivered')
            AND NOT EXISTS (SELECT 1 FROM social_candidates WHERE platform='bilibili' AND account_id=:account AND item_id=:item)
            AND NOT EXISTS (SELECT 1 FROM social_jobs WHERE platform='bilibili' AND kind IN ('auto_action','debrief')
                AND (status IN ('queued','running') OR (status='failed' AND last_error='platform_paused'))
                AND account_id=:account AND CASE WHEN json_valid(payload) THEN json_extract(payload,'$.itemId') END=:item
                AND (kind='debrief' OR CASE WHEN json_valid(payload) THEN json_type(payload,'$.text') END IS NULL))""",
                              {"account": account, "item": item_id}).fetchone()
        prefix = "data:image/jpeg;base64,"
        if not row or prefix not in row[0]:
            return
        try:
            payload = json.loads(row[0])
        except (ValueError, RecursionError):
            return
        if not isinstance(payload, dict) or not isinstance(payload.get("summary"), str) or not payload["summary"].strip():
            return
        material = payload.get("material")
        if not isinstance(material, dict) or not isinstance(material.get("frames"), list):
            return
        changed = False
        for frame in material["frames"]:
            encoded = frame.get("dataUrl") if isinstance(frame, dict) else None
            if isinstance(encoded, str) and encoded.startswith(prefix):
                try:
                    raw = base64.b64decode(encoded[len(prefix):], validate=True)
                except (ValueError, binascii.Error):
                    continue
                frame["sha256"] = hashlib.sha256(raw).hexdigest()
                del frame["dataUrl"]
                changed = True
        if changed:
            self.db.execute("UPDATE social_items SET payload=? WHERE platform='bilibili' AND account_id=? AND item_id=?",
                            (_payload_json(payload), account, item_id))

    def save_account(self, platform: str, account_id: str, handle: str, credential: Mapping[str, Any],
                     state: str = "ready", now: int | None = None) -> None:
        if platform not in ADAPTERS:
            raise SocialError("account_invalid", "社交账号标识无效。")
        account_id = _account_id(account_id)
        if not self.vault:
            raise SocialError("credential_crypto", "尚未配置社交凭据密钥。")
        sealed = self.vault.seal(platform, account_id, credential)
        with self.db:
            self.db.execute(
                "INSERT INTO social_accounts VALUES(?,?,?,?,?,?) ON CONFLICT(platform,account_id) DO UPDATE SET handle=excluded.handle,state=excluded.state,credential=excluded.credential,updated_at=excluded.updated_at",
                (platform, account_id, _text(handle, 128), state, sealed, int(now or time.time())),
            )

    def account(self, platform: str, account_id: str) -> dict[str, Any] | None:
        row = self.db.execute("SELECT * FROM social_accounts WHERE platform=? AND account_id=?", (platform, account_id)).fetchone()
        if not row:
            return None
        return {"platform": row[0], "accountId": row[1], "handle": row[2], "state": row[3], "updatedAt": row[5]}

    def require_login(self, platform, account_id):
        with self.db:
            self.db.execute("UPDATE social_accounts SET state='authorization_pending' WHERE platform=? AND account_id=?",
                            (platform, account_id))

    def credential(self, platform: str, account_id: str) -> dict[str, Any]:
        if not self.vault:
            raise SocialError("credential_crypto", "尚未配置社交凭据密钥。")
        row = self.db.execute("SELECT credential FROM social_accounts WHERE platform=? AND account_id=?", (platform, account_id)).fetchone()
        if not row:
            raise SocialError("account_missing", "社交账号尚未登录。")
        return self.vault.open(platform, account_id, bytes(row[0]))

    def update_session(self, platform: str, account_id: str, session_id: str, now: int | None = None) -> None:
        """Persist a refreshed browser session without exposing its material."""
        credential = self.credential(platform, account_id)
        credential["sessionId"] = session_id
        account = self.account(platform, account_id)
        if not account:
            raise SocialError("account_missing", "社交账号尚未登录。")
        self.save_account(platform, account_id, account["handle"], credential, account["state"], now)

    def ingest(self, platform: str, account_id: str, activities: Iterable[Activity], now: int | None = None,
               *, destination: str | None = None, criteria="") -> list[Activity]:
        if platform not in ADAPTERS:
            raise SocialError("platform_invalid", "不支持此社交平台。")
        account_id = _account_id(account_id)
        if destination is not None:
            destination = _destination(destination)
        now = int(now or time.time())
        fresh: list[Activity] = []
        with self.db:
            for item in activities:
                if item.platform != platform or not item.item_id:
                    continue
                item_id = _item_id(item.item_id)
                payload = _payload_json(item.payload)
                inserted = self.db.execute(
                    "INSERT OR IGNORE INTO social_items VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (platform, account_id, item_id, _text(item.author, 128), _url(item.url), _text(item.title, 240),
                     _text(item.text), _epoch(item.published_at, now), payload, now),
                ).rowcount
                if inserted:
                    fresh.append(item)
                if destination is not None:
                    key = (platform, account_id, item_id, destination)
                    self.db.execute("""INSERT OR IGNORE INTO social_candidates(platform,account_id,item_id,destination)
                        SELECT ?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM social_outbox WHERE
                            platform=? AND account_id=? AND item_id=? AND destination=?)
                        AND NOT EXISTS (SELECT 1 FROM social_feedback WHERE
                            platform=? AND account_id=? AND item_id=? AND destination=? AND decision='rejected')
                        AND NOT EXISTS (SELECT 1 FROM social_skipped WHERE
                            platform=? AND account_id=? AND item_id=? AND destination=? AND criteria=?)""",
                                    (*key, *key, *key, *key, criteria))
                    # A later feed card may supply subtitles for a previously
                    # unwatched video. Preserve earlier evidence if it supplies none.
                    if not inserted and platform == "bilibili" and _has_video_evidence(item.payload.get("material", {})):
                        self.db.execute("""UPDATE social_items SET payload=? WHERE platform=? AND account_id=? AND item_id=?
                            AND EXISTS (SELECT 1 FROM social_candidates WHERE platform=? AND account_id=? AND item_id=? AND destination=?)
                            AND NOT EXISTS (SELECT 1 FROM social_outbox WHERE platform=? AND account_id=? AND item_id=?)""",
                                        (payload, *key[:3], *key, *key[:3]))
        return fresh

    def ingest_and_enqueue(self, platform: str, account_id: str, activities: Iterable[Activity],
                           selected_ids: set[str], destination: str, now: int | None = None, *,
                           skipped=(), criteria="", public_action=None) -> list[Activity]:
        """Persist an observation and its selected outbox rows in one transaction."""
        if platform not in ADAPTERS:
            raise SocialError("platform_invalid", "不支持此社交平台。")
        account_id = _account_id(account_id)
        selected_ids = {_item_id(item_id) for item_id in selected_ids}
        destination = _destination(destination)
        now = int(now or time.time())
        fresh: list[Activity] = []
        with self.db:
            for item in activities:
                if item.platform != platform or not item.item_id:
                    continue
                item_id = _item_id(item.item_id)
                payload = _payload_json(item.payload)
                inserted = self.db.execute(
                    "INSERT OR IGNORE INTO social_items VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (platform, account_id, item_id, _text(item.author, 128), _url(item.url), _text(item.title, 240),
                     _text(item.text), _epoch(item.published_at, now), payload, now),
                ).rowcount
                if inserted:
                    fresh.append(item)
                elif item.payload:
                    self.db.execute(
                        "UPDATE social_items SET payload=? WHERE platform=? AND account_id=? AND item_id=?",
                        (payload, platform, account_id, item_id),
                    )
                if item_id in selected_ids:
                    queued = self.db.execute(
                        "INSERT OR IGNORE INTO social_outbox(platform,account_id,item_id,destination,status,attempts,next_at,last_error) VALUES(?,?,?,?,?,?,?,?)",
                        (platform, account_id, item_id, destination, "queued", 0, now, ""),
                    ).rowcount
                    if queued and public_action and platform == "bilibili" and _has_video_evidence(item.payload.get("material", {})):
                        job_id = secrets.token_hex(16)
                        plan = {**public_action, "itemId": item_id, "executionId": "exec:" + job_id}
                        self.db.execute("INSERT INTO social_jobs(id,platform,account_id,kind,payload,status,attempts,next_at) "
                                        "VALUES(?,?,?,'auto_action',?,'queued',0,?)",
                                        (job_id, platform, account_id, _job_payload(plan)[1], now))
                elif item_id in skipped:
                    self.db.execute("INSERT OR REPLACE INTO social_skipped VALUES(?,?,?,?,?)",
                                    (platform, account_id, item_id, destination, criteria))
                if item_id in selected_ids or item_id in skipped:
                    self.db.execute("DELETE FROM social_candidates WHERE platform=? AND account_id=? AND item_id=? AND destination=?",
                                    (platform, account_id, item_id, destination))
        return fresh

    def recommendation_candidates(self, platform, account, destination, now, criteria):
        """Load bounded selection cards, leaving transcripts and images on disk."""
        def due(retrying):
            return list(self.db.execute("""SELECT i.item_id,i.author,i.url,i.title,i.text,i.published_at,c.selected_for,
                CASE WHEN i.platform='x' THEN json_object('kind',json_extract(i.payload,'$.kind'),
                    'material',json_object('quoted',json_extract(i.payload,'$.material.quoted'))) ELSE '{}' END
                FROM social_candidates c JOIN social_items i USING(platform,account_id,item_id)
                LEFT JOIN social_outbox o USING(platform,account_id,item_id,destination)
                LEFT JOIN social_feedback f USING(platform,account_id,item_id,destination)
                WHERE c.platform=? AND c.account_id=? AND c.destination=? AND c.retry_at<=? AND (c.retry_at>0)=?
                AND o.item_id IS NULL AND coalesce(f.decision,'')!='rejected'
                ORDER BY c.retry_at,c.rowid LIMIT ?""", (platform, account, destination, now, retrying, OBSERVATION_BATCH)))

        fresh, retries = due(False), due(True)
        # Keep capacity for new cards when unavailable videos repeatedly come
        # due, and for old attempts when every new feed is full.
        retry_count = min(len(retries), max(OBSERVATION_BATCH // 2, OBSERVATION_BATCH - len(fresh)))
        rows = fresh[:OBSERVATION_BATCH - retry_count] + retries[:retry_count]
        cards = [Activity(platform, *row[:6], json.loads(row[7])) for row in rows]
        return cards, {row[0] for row in rows if row[6] == criteria}

    def record_selection(self, platform, account, destination, criteria, cards, selected):
        with self.db:
            for card in cards:
                key = (platform, account, card.item_id, destination)
                if card.item_id in selected:
                    self.db.execute("""UPDATE social_candidates SET selected_for=?
                        WHERE platform=? AND account_id=? AND item_id=? AND destination=?""", (criteria, *key))
                else:
                    self.db.execute("INSERT OR REPLACE INTO social_skipped VALUES(?,?,?,?,?)", (*key, criteria))
                    self.db.execute("DELETE FROM social_candidates WHERE platform=? AND account_id=? AND item_id=? AND destination=?", key)

    def defer_candidates(self, platform, account, destination, cards, retry_at):
        with self.db:
            self.db.executemany("UPDATE social_candidates SET retry_at=? WHERE platform=? AND account_id=? AND item_id=? AND destination=?",
                                ((retry_at, platform, account, card.item_id, destination) for card in cards))

    def recent_feedback(self, platform, account, destination):
        rows = self.db.execute("""SELECT f.item_id,i.author,substr(coalesce(nullif(i.title,''),i.text),1,120),
                                         f.decision,substr(f.reason,1,240)
                                  FROM social_feedback f JOIN social_items i USING(platform,account_id,item_id)
                                  WHERE f.platform=? AND f.account_id=? AND f.destination=?
                                  ORDER BY f.created_at DESC, f.item_id LIMIT 8""", (platform, account, destination))
        return [dict(zip(("itemId", "author", "title", "decision", "reason"), row)) for row in rows]

    def item(self, platform: str, account_id: str, item_id: str) -> Activity | None:
        row = self.db.execute(
            "SELECT author,url,title,text,published_at,payload FROM social_items WHERE platform=? AND account_id=? AND item_id=?",
            (platform, account_id, item_id),
        ).fetchone()
        if not row:
            return None
        try:
            payload = json.loads(row[5])
        except (TypeError, ValueError):
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        return Activity(platform, item_id, row[0], row[1], row[2], row[3], row[4], payload)

    def enqueue(self, platform: str, account_id: str, item_id: str, destination: str, now: int | None = None) -> bool:
        if platform not in ADAPTERS:
            raise SocialError("platform_invalid", "不支持此社交平台。")
        account_id = _account_id(account_id)
        item_id = _item_id(item_id)
        destination = _destination(destination)
        now = int(now or time.time())
        with self.db:
            if self.db.execute(
                    "SELECT 1 FROM social_items WHERE platform=? AND account_id=? AND item_id=?",
                    (platform, account_id, item_id)).fetchone() is None:
                raise SocialError("item_missing", "活动内容已不存在。")
            return bool(self.db.execute(
                "INSERT OR IGNORE INTO social_outbox(platform,account_id,item_id,destination,status,attempts,next_at,last_error) VALUES(?,?,?,?,?,?,?,?)",
                (platform, account_id, item_id, destination, "queued", 0, now, ""),
            ).rowcount)

    def due(self, now: int | None = None, limit: int = 20) -> list[dict[str, Any]]:
        now = int(now or time.time())
        rows = self.db.execute(
            "SELECT platform,account_id,item_id,destination,status,attempts,next_at,last_error FROM social_outbox "
            "WHERE status IN ('queued','reconciling') AND next_at<=? ORDER BY next_at LIMIT ?",
            (now, max(1, min(limit, 100))),
        )
        return [dict(zip(("platform", "accountId", "itemId", "destination", "status", "attempts", "nextAt", "lastError"), row)) for row in rows]

    def claim_due(self, now: int | None = None, limit: int = 20) -> list[dict[str, Any]]:
        """Atomically claim queued deliveries before any external QQ call."""
        now = int(now or time.time())
        limit = max(1, min(limit, 100))
        with self.db:
            rows = list(self.db.execute(
                "SELECT platform,account_id,item_id,destination,status,attempts,next_at,last_error "
                "FROM social_outbox WHERE status IN ('queued','reconciling') AND next_at<=? ORDER BY next_at LIMIT ?",
                (now, limit),
            ))
            claimed = []
            for row in rows:
                updated = self.db.execute(
                    "UPDATE social_outbox SET status=? WHERE platform=? AND account_id=? AND item_id=? AND destination=? AND status=?",
                    ("checking" if row[4] == "reconciling" else "sending", *row[:5]),
                ).rowcount
                if updated == 1:
                    claimed.append(row)
        return [dict(zip(("platform", "accountId", "itemId", "destination", "status", "attempts", "nextAt", "lastError"), row)) for row in claimed]

    def mark_delivery(self, key: Mapping[str, Any], success: bool, error: str | Exception = "", now: int | None = None) -> None:
        now = int(now or time.time())
        attempts = int(key.get("attempts", 0)) + (0 if success else 1)
        checking = key.get("status") == "reconciling"
        claim = (key["platform"], key["accountId"], key["itemId"], key["destination"], "checking" if checking else "sending")
        if success:
            with self.db:
                self.db.execute("UPDATE social_outbox SET status='delivered',delivered_at=?,last_error='' WHERE platform=? AND account_id=? AND item_id=? AND destination=? AND status=?",
                                (now, *claim))
            return
        if checking or isinstance(error, SocialError) and error.code == "delivery_pending":
            # Once dispatched, only lookup is allowed. A history outage has no
            # fixed deadline. Back off between checks, including across restarts.
            status, next_at = "reconciling", now + min(3600, 30 * 2 ** min(attempts - 1, 7))
        elif isinstance(error, SocialError) and error.code in ("delivery_unavailable", "quiet_hours", "session_changed"):
            status, next_at = "queued", now + min(3600, 5 * 2 ** min(attempts - 1, 10))
        elif attempts >= MAX_RETRIES:
            status, next_at = "failed", now
        else:
            status, next_at = "queued", now + min(3600, 2 ** min(attempts, 10))
        with self.db:
            self.db.execute("UPDATE social_outbox SET status=?,attempts=?,next_at=?,last_error=? WHERE platform=? AND account_id=? AND item_id=? AND destination=? AND status=?",
                            (status, attempts, next_at, _text(str(error), 240), *claim))

    def recover(self, now: int | None = None) -> int:
        now = int(now or time.time())
        with self.db:
            cur = self.db.execute("UPDATE social_outbox SET status=CASE status WHEN 'checking' THEN 'reconciling' ELSE 'queued' END,next_at=? "
                                  "WHERE status IN ('sending','checking')", (now,))
        return cur.rowcount

    def recover_jobs(self, now: int | None = None) -> int:
        now = int(now or time.time())
        with self.db:
            cur = self.db.execute("UPDATE social_jobs SET status='queued',next_at=? WHERE status='running'", (now,))
        return cur.rowcount

    def claim_due_jobs(self, now: int | None = None, limit: int = 20) -> list[dict[str, Any]]:
        now = int(now or time.time())
        limit = max(1, min(limit, 100))
        with self.db:
            rows = list(self.db.execute(
                "SELECT id,platform,account_id,kind,payload,status,attempts,next_at,last_error "
                "FROM social_jobs WHERE status='queued' AND next_at<=? ORDER BY next_at LIMIT ?",
                (now, limit),
            ))
            claimed = []
            for row in rows:
                try:
                    payload, encoded = _job_payload(json.loads(row[4]))
                except (TypeError, ValueError, SocialError):
                    payload, encoded = {}, "{}"
                execution_id = payload.get("executionId")
                if not isinstance(execution_id, str) or not re.fullmatch(r"exec:[0-9a-f]{32}", execution_id):
                    execution_id = f"exec:{secrets.token_hex(16)}"
                    payload["executionId"] = execution_id
                    _, encoded = _job_payload(payload)
                updated = self.db.execute(
                    "UPDATE social_jobs SET status='running',payload=? WHERE id=? AND status='queued'",
                    (encoded, row[0]),
                ).rowcount
                if updated == 1:
                    claimed.append((row, payload))
        result = []
        for row, payload in claimed:
            result.append({"id": row[0], "platform": row[1], "accountId": row[2], "kind": row[3],
                           "payload": payload, "status": "running", "attempts": row[6], "nextAt": row[7],
                           "lastError": row[8]})
        return result

    def _day(self, now: int) -> str:
        return time.strftime("%Y-%m-%d", (time.localtime if self.local_calendar else time.gmtime)(now))

    def set_quota(self, platform: str, account_id: str, kind: str, quota: int,
                  now: int | None = None) -> None:
        if platform not in ADAPTERS:
            raise SocialError("platform_invalid", "不支持此社交平台。")
        account_id = _account_id(account_id)
        now = int(now or time.time())
        quota = _quota_value(quota)
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", kind):
            raise SocialError("quota_invalid", "社交任务配额无效。")
        with self.db:
            self.db.execute(
                "INSERT INTO social_quota(day,platform,account_id,kind,used,quota,updated_at) VALUES(?,?,?,?,0,?,?) "
                "ON CONFLICT(day,platform,account_id,kind) DO UPDATE SET quota=excluded.quota,updated_at=excluded.updated_at",
                (self._day(now), platform, account_id, kind, quota, now),
            )

    def reserve_quota(self, platform: str, account_id: str, kind: str, quota: int,
                      now: int | None = None, reservation_id: str | None = None, *, per_day=False) -> int:
        """Reserve one unit atomically, optionally idempotent across job retries."""
        if platform not in ADAPTERS:
            raise SocialError("platform_invalid", "不支持此社交平台。")
        account_id = _account_id(account_id)
        now = int(now or time.time())
        quota = _quota_value(quota)
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", kind):
            raise SocialError("quota_invalid", "社交任务配额无效。")
        if reservation_id is not None and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,192}", reservation_id):
            raise SocialError("quota_invalid", "社交任务配额预留标识无效。")
        day = self._day(now)
        with self.db:
            if per_day and reservation_id:
                # Older releases recorded the same stable key without a date.
                # Reuse that reservation on its original day; a later attempt
                # must fit the new day's public action budget.
                legacy = self.db.execute("SELECT day FROM social_quota_reservations WHERE reservation_id=?",
                                         (reservation_id,)).fetchone()
                if legacy is None or legacy[0] != day:
                    reservation_id = f"{reservation_id}:{day}"
            if reservation_id:
                existing = self.db.execute(
                    "SELECT day,platform,account_id,kind FROM social_quota_reservations WHERE reservation_id=?",
                    (reservation_id,),
                ).fetchone()
                if existing:
                    existing_day, existing_platform, existing_account, existing_kind = existing
                    if (existing_platform, existing_account, existing_kind) != (platform, account_id, kind):
                        raise SocialError("quota_invalid", "社交任务配额预留标识冲突。")
                    current = self.db.execute(
                        "SELECT used FROM social_quota WHERE day=? AND platform=? AND account_id=? AND kind=?",
                        (existing_day, platform, account_id, kind),
                    ).fetchone()
                    return int(current[0]) if current else 0
            self.db.execute(
                "INSERT OR IGNORE INTO social_quota(day,platform,account_id,kind,used,quota,updated_at) VALUES(?,?,?,?,0,?,?)",
                (day, platform, account_id, kind, quota, now),
            )
            cur = self.db.execute(
                "UPDATE social_quota SET used=used+1,updated_at=? WHERE day=? AND platform=? AND account_id=? AND kind=? AND used<quota",
                (now, day, platform, account_id, kind),
            )
            if cur.rowcount != 1:
                raise QuotaExceeded(kind)
            if reservation_id:
                self.db.execute(
                    "INSERT INTO social_quota_reservations(reservation_id,day,platform,account_id,kind,created_at) VALUES(?,?,?,?,?,?)",
                    (reservation_id, day, platform, account_id, kind, now),
                )
            return int(self.db.execute(
                "SELECT used FROM social_quota WHERE day=? AND platform=? AND account_id=? AND kind=?",
                (day, platform, account_id, kind),
            ).fetchone()[0])

    def quota(self, platform: str, account_id: str, kind: str, now: int | None = None) -> dict[str, int]:
        day = self._day(int(now or time.time()))
        row = self.db.execute(
            "SELECT used,quota FROM social_quota WHERE day=? AND platform=? AND account_id=? AND kind=?",
            (day, platform, account_id, kind),
        ).fetchone()
        return {"used": int(row[0]), "quota": int(row[1])} if row else {"used": 0, "quota": 0}

    def record_feedback(self, platform: str, account_id: str, item_id: str, destination: str,
                        decision: str, reason: str = "", now: int | None = None) -> None:
        if platform not in ADAPTERS:
            raise SocialError("platform_invalid", "不支持此社交平台。")
        account_id = _account_id(account_id)
        item_id = _item_id(item_id)
        if decision not in ("accepted", "rejected", "deferred"):
            raise SocialError("feedback_invalid", "反馈类型无效。")
        destination = _destination(destination)
        now = int(now or time.time())
        with self.db:
            self.db.execute(
                "INSERT INTO social_feedback VALUES(?,?,?,?,?,?,?) ON CONFLICT(platform,account_id,item_id,destination) DO UPDATE SET decision=excluded.decision,reason=excluded.reason,created_at=excluded.created_at",
                (platform, account_id, item_id, destination, decision, _text(reason, 500), now),
            )
            if decision == "rejected":
                self.db.execute(
                    "UPDATE social_outbox SET status='cancelled',last_error=? WHERE platform=? AND account_id=? AND item_id=? AND destination=? AND status IN ('queued','sending','reconciling','checking')",
                    ("用户拒绝推荐。", platform, account_id, item_id, destination),
                )

    def schedule(self, platform: str, account_id: str, kind: str, payload: Mapping[str, Any],
                 next_at: int, job_id: str | None = None) -> str:
        """Persist an idempotent observation/action job for the next scheduler tick."""
        if platform not in ADAPTERS or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", account_id):
            raise SocialError("job_invalid", "社交调度任务标识无效。")
        ident = job_id or secrets.token_hex(16)
        if not re.fullmatch(r"[0-9a-f]{32}", ident) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", kind):
            raise SocialError("job_invalid", "社交调度任务格式无效。")
        try:
            next_at = int(next_at)
        except (TypeError, ValueError, OverflowError) as exc:
            raise SocialError("job_invalid", "社交调度时间格式无效。") from exc
        if next_at < 0 or next_at > 4_102_444_800:
            raise SocialError("job_invalid", "社交调度时间超出范围。")
        if not isinstance(payload, Mapping):
            raise SocialError("job_invalid", "社交调度任务格式无效。")
        payload = dict(payload)
        execution_id = payload.get("executionId")
        if execution_id is None:
            payload["executionId"] = f"exec:{secrets.token_hex(16)}"
        else:
            _execution_id(execution_id)
        _, encoded = _job_payload(payload)
        with self.db:
            self.db.execute(
                "INSERT OR IGNORE INTO social_jobs(id,platform,account_id,kind,payload,status,attempts,next_at) VALUES(?,?,?,?,?,?,?,?)",
                (ident, platform, account_id, kind, encoded, "queued", 0, next_at),
            )
        return ident

    def due_jobs(self, now: int | None = None, limit: int = 20) -> list[dict[str, Any]]:
        now = int(now or time.time())
        rows = self.db.execute(
            "SELECT id,platform,account_id,kind,payload,status,attempts,next_at,last_error FROM social_jobs WHERE status='queued' AND next_at<=? ORDER BY next_at LIMIT ?",
            (now, max(1, min(limit, 100))),
        )
        result = []
        for row in rows:
            try:
                payload = json.loads(row[4])
            except (TypeError, ValueError):
                payload = {}
            result.append({"id": row[0], "platform": row[1], "accountId": row[2], "kind": row[3],
                           "payload": payload, "status": row[5], "attempts": row[6], "nextAt": row[7],
                           "lastError": row[8]})
        return result

    def finish_job(self, job: Mapping[str, Any], success: bool, error: str = "", now: int | None = None) -> None:
        now = int(now or time.time())
        if success:
            with self.db:
                self.db.execute("UPDATE social_jobs SET status='done',last_error='' WHERE id=? AND status='running'", (job["id"],))
            return
        attempts = int(job.get("attempts", 0)) + 1
        interval = (job.get("payload") or {}).get("intervalSeconds")
        recurring_read = job.get("kind") == "observe" and type(interval) is int and 60 <= interval <= 604800
        payload = job.get("payload") or {}
        checking = error == "publication_uncertain" or payload.get("reconcileOnly") is True
        public_retry = (job.get("platform") == "bilibili" and job.get("kind") in ("action", "auto_action")
                        and payload.get("action") in PUBLIC_ACTIONS and error in PUBLIC_RETRY_ERRORS)
        status = "failed" if attempts >= MAX_RETRIES and not (recurring_read or checking or public_retry) else "queued"
        if error in ("publication_conflict", "publication_rejected", "action_invalid", "action_unavailable",
                     "browser_request_invalid", "browser_request", "item_invalid"):
            status = "failed"
        delay = min(3600, 2 ** min(attempts, 12))
        if recurring_read and attempts >= MAX_RETRIES:
            delay = max(delay, min(3600, interval))
        if checking:
            delay = max(delay, 30)
        next_at = now if status == "failed" else now + delay
        with self.db:
            if checking and not payload.get("reconcileOnly"):
                self.db.execute("UPDATE social_jobs SET payload=? WHERE id=? AND status='running'",
                                (_job_payload({**payload, "reconcileOnly": True})[1], job["id"]))
            self.db.execute("UPDATE social_jobs SET status=?,attempts=?,next_at=?,last_error=? WHERE id=? AND status='running'",
                            (status, attempts, next_at, _text(error, 240), job["id"]))
            if error == "login_required":
                self.require_login(job["platform"], job["accountId"])

    def reschedule_job(self, job: Mapping[str, Any], next_at: int, execution_id: str | None = None) -> None:
        """Return a successful recurring job to the durable queue."""
        try:
            next_at = int(next_at)
        except (TypeError, ValueError, OverflowError) as exc:
            raise SocialError("job_invalid", "社交调度时间格式无效。") from exc
        if not 0 <= next_at <= 4_102_444_800:
            raise SocialError("job_invalid", "社交调度时间超出范围。")
        payload, _ = _job_payload(job.get("payload", {}))
        payload["executionId"] = execution_id or f"exec:{secrets.token_hex(16)}"
        _execution_id(payload["executionId"])
        _, encoded = _job_payload(payload)
        with self.db:
            self.db.execute(
                "UPDATE social_jobs SET status='queued',attempts=0,next_at=?,payload=?,last_error='' WHERE id=? AND status='running'",
                (next_at, encoded, job["id"]),
            )

    def defer_for_quota(self, job: Mapping[str, Any], now: int) -> None:
        next_day = (now // 86_400 + 1) * 86_400
        if self.local_calendar:
            local = time.localtime(now)
            next_day = int(time.mktime((local.tm_year, local.tm_mon, local.tm_mday + 1, 0, 0, 0, 0, 0, -1)))
        with self.db:
            self.db.execute(
                "UPDATE social_jobs SET status='queued',next_at=?,last_error='quota_exceeded' WHERE id=? AND status='running'",
                (next_day, job["id"]),
            )


class SocialRuntime:
    """Coordinator used by the worker and the account UI."""

    def __init__(self, store: SocialStore, browser: BrowserBridge, deliver: Callable[[str, str, Activity], Any],
                 now: Callable[[], int] | None = None,
                 deliver_with_key: Callable[[str, str, str, Activity], Any] | None = None,
                 reconcile_with_key: Callable[[str, str, str, Activity], Any] | None = None):
        self.store, self.browser, self.deliver = store, browser, deliver
        self.deliver_with_key = deliver_with_key
        self.reconcile_with_key = reconcile_with_key
        self.now = now or (lambda: int(time.time()))
        self.store.recover(self.now())
        self.store.recover_jobs(self.now())

    def login(self, platform: str, account_id: str, handle: str = "") -> dict[str, Any]:
        if platform not in ADAPTERS:
            raise SocialError("platform_invalid", "不支持此社交平台。")
        result = self.browser.login(platform, account_id)
        if isinstance(result, Mapping) and result.get("phase") == "authorization_pending":
            self.store.require_login(platform, account_id)
            return {"phase": "authorization_pending"}
        session = result.get("sessionId") if isinstance(result, Mapping) else None
        if not isinstance(session, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", session):
            raise SocialError("login_unconfirmed", "浏览器没有确认社交登录会话。")
        if result.get("identity") and self.store.account(platform, account_id):
            previous = self.store.credential(platform, account_id).get("identity")
            if previous and result["identity"] != previous:
                self.store.require_login(platform, account_id)
                raise SocialError("platform_account_changed", "此次登录的平台账号与原订阅不同，请登录原账号。")
        credential = dict(result)
        credential["sessionId"] = session
        self.store.save_account(platform, account_id, handle or str(result.get("handle") or result.get("identity") or ""),
                                credential, now=self.now())
        return self.store.account(platform, account_id) or {}

    def action(self, platform: str, account_id: str, item: Activity, name: str, text: str = "",
               request_id: str | None = None, main_uid: str | None = None, *, reconcile_only=False) -> Mapping[str, Any]:
        if platform not in ADAPTERS:
            raise SocialError("platform_invalid", "不支持此社交平台。")
        if not isinstance(item, Activity) or item.platform != platform:
            raise SocialError("item_invalid", "社交活动与平台不匹配。")
        _item_id(item.item_id)
        credential = self.store.credential(platform, account_id)
        session = credential.get("sessionId")
        if not isinstance(session, str):
            raise SocialError("session_invalid", "社交浏览会话已失效。")
        payload = ADAPTERS[platform].action_payload(name, item, text, main_uid)
        request_id = request_id or f"manual:{secrets.token_hex(16)}"
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,192}", request_id):
            raise SocialError("action_invalid", "社交操作请求标识无效。")
        payload["requestId"] = request_id
        if reconcile_only:
            payload["reconcileOnly"] = True
        try:
            return self.browser.action(platform, account_id, session, name, payload)
        except Exception as failure:
            if platform == "bilibili" and name in PUBLIC_ACTIONS:
                if isinstance(failure, SocialError):
                    raise
                raise SocialError("publication_uncertain", "等待核对浏览器发布回执。") from failure
            if isinstance(failure, SocialError) and failure.code in (
                    "publication_uncertain", "publication_conflict", "publication_rejected", "login_required"):
                raise
            try:
                refreshed = self.browser.refresh(platform, account_id, session)
                next_session = refreshed.get("sessionId") if isinstance(refreshed, Mapping) else None
                if not isinstance(next_session, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", next_session):
                    raise SocialError("browser_recovery", "浏览器没有返回有效的恢复会话。")
                if next_session != session:
                    self.store.update_session(platform, account_id, next_session, self.now())
                return self.browser.action(platform, account_id, next_session, name, payload)
            except SocialError:
                raise
            except Exception as recovery_error:
                raise SocialError("browser_unavailable", "社交浏览器暂时不可用。") from recovery_error

    @staticmethod
    def delivery_id(row: Mapping[str, Any]) -> str:
        """Return a stable key that a QQ bridge can use for idempotency."""
        raw = "|".join(str(row.get(key, "")) for key in ("platform", "accountId", "itemId", "destination"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _deliver_one(self, row: Mapping[str, Any], item: Activity) -> Any:
        if row["status"] == "reconciling":
            if self.reconcile_with_key is None:
                raise SocialError("delivery_pending", "等待 QQ 历史回执核对服务。")
            return self.reconcile_with_key(self.delivery_id(row), row["destination"], row["platform"], item)
        if self.deliver_with_key is not None:
            return self.deliver_with_key(self.delivery_id(row), row["destination"], row["platform"], item)
        return self.deliver(row["destination"], row["platform"], item)

    def _session(self, platform: str, account_id: str) -> str:
        account = self.store.account(platform, account_id)
        if not account:
            raise SocialError("account_missing", "社交账号尚未登录。")
        if account["state"] != "ready":
            raise SocialError("login_required", "请重新完成平台网页登录。")
        session = self.store.credential(platform, account_id).get("sessionId")
        if not isinstance(session, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", session):
            raise SocialError("session_invalid", "社交浏览会话已失效。")
        return session

    def _snapshot(self, platform: str, account_id: str, session: str) -> Mapping[str, Any]:
        try:
            return self.browser.snapshot(platform, account_id, session)
        except Exception as exc:
            if isinstance(exc, SocialError) and exc.code not in REFRESHABLE_READ_ERRORS:
                raise
            try:
                refreshed = self.browser.refresh(platform, account_id, session)
                next_session = refreshed.get("sessionId") if isinstance(refreshed, Mapping) else None
                if not isinstance(next_session, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", next_session):
                    raise SocialError("browser_recovery", "浏览器没有返回有效的恢复会话。")
                if next_session != session:
                    self.store.update_session(platform, account_id, next_session, self.now())
                return self.browser.snapshot(platform, account_id, next_session)
            except SocialError:
                raise
            except Exception as recovery_error:
                raise SocialError("browser_unavailable", "社交浏览器暂时不可用。") from recovery_error

    def read_material(self, platform: str, account_id: str, item_id: str) -> dict[str, Any]:
        """Read bounded subtitles, frame evidence, or an X thread for one item.

        Browser material is deliberately returned as evidence metadata.  The
        model must receive the actual bounded text or frame descriptions from
        the browser adapter, and cannot infer a successful read from a title
        alone.
        """
        if platform not in ADAPTERS:
            raise SocialError("platform_invalid", "不支持此社交平台。")
        item = self.store.item(platform, account_id, item_id)
        if item is None:
            raise SocialError("item_missing", "活动内容已不存在。")
        return self._material_for(account_id, item)

    def _material_for(self, account_id: str, item: Activity) -> dict[str, Any]:
        platform, item_id = item.platform, item.item_id
        session = self._session(platform, account_id)
        fetch = getattr(self.browser, "material", None)
        raw: Mapping[str, Any] | None = None
        if callable(fetch):
            try:
                candidate = fetch(platform, account_id, session, item_id)
                raw = candidate if isinstance(candidate, Mapping) else None
            except Exception as exc:
                if isinstance(exc, SocialError) and exc.code not in REFRESHABLE_READ_ERRORS:
                    raise
                try:
                    refreshed = self.browser.refresh(platform, account_id, session)
                    next_session = refreshed.get("sessionId") if isinstance(refreshed, Mapping) else None
                    if not isinstance(next_session, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", next_session):
                        raise SocialError("browser_recovery", "浏览器没有返回有效的恢复会话。")
                    if next_session != session:
                        self.store.update_session(platform, account_id, next_session, self.now())
                    candidate = fetch(platform, account_id, next_session, item_id)
                    raw = candidate if isinstance(candidate, Mapping) else None
                except SocialError:
                    raise
                except Exception as recovery_error:
                    raise SocialError("browser_unavailable", "社交浏览器暂时不可用。") from recovery_error
        embedded = item.payload.get("material")
        if raw is None:
            raw = embedded if isinstance(embedded, Mapping) else None
        if raw is None and platform == "x" and item.text:
            raw = {}
        if raw is None:
            raise SocialError("material_unavailable", "平台没有返回可读取的内容材料。")
        material = ADAPTERS[platform].material(raw, item)
        if isinstance(embedded, Mapping) and platform == "x":
            for key in ("quoted", "reposted", "sources"):
                if embedded.get(key) and not material.get(key):
                    material[key] = embedded[key]
            if embedded.get("thread"):
                existing = {row["id"] for row in material["thread"]}
                captured = ADAPTERS[platform].material(embedded, item)["thread"]
                material["thread"] = (material["thread"] + [row for row in captured if row["id"] not in existing])[:MAX_THREAD_ENTRIES]
        material.update({"platform": platform, "itemId": item.item_id, "url": item.url,
                         "title": item.title, "author": item.author})
        return material

    def discover(self, platform: str, account_id: str) -> list[Activity]:
        """Read one bounded feed snapshot without persisting or sending it."""
        if platform not in ADAPTERS:
            raise SocialError("platform_invalid", "不支持此社交平台。")
        session = self._session(platform, account_id)
        return ADAPTERS[platform].parse(self._snapshot(platform, account_id, session))

    def debrief(self, platform: str, account_id: str, item_id: str,
                interest: str = "", model: ModelBridge | None = None) -> Activity:
        """Read bounded evidence for one item and ask the model for a summary."""
        if platform not in ADAPTERS:
            raise SocialError("platform_invalid", "不支持此社交平台。")
        if model is None:
            raise SocialError("model_unavailable", "社交总结需要模型。")
        item = self.store.item(platform, account_id, _item_id(item_id))
        if item is None:
            raise SocialError("item_missing", "活动内容已不存在。")
        return self._summarize(item, self._material_for(account_id, item), interest, model)

    @staticmethod
    def _summarize(item: Activity, material: Mapping[str, Any], interest: str, model: ModelBridge,
                   *, before_model: Callable[[], None] | None = None) -> Activity:
        if item.platform == "bilibili" and not _has_video_evidence(material):
            raise SocialError("material_unavailable", "该视频还没有可用于总结的字幕或画面。")
        if before_model:
            before_model()
        enriched = replace(item, payload={**item.payload, "material": material})
        try:
            summary = _text(model.summarize(item.platform, enriched, _text(interest, 1000)), 4000)
        except Exception as exc:
            raise SocialError("model_summary", "模型总结暂时不可用。") from exc
        if not summary:
            raise SocialError("model_summary", "模型没有返回可读的总结。")
        return replace(enriched, payload={**enriched.payload, "summary": summary})

    def _observation_material(self, account: str, item: Activity):
        material = item.payload.get("material", {})
        if item.platform == "bilibili" and _has_video_evidence(material):
            return material
        try:
            return self._material_for(account, item)
        except SocialError as exc:
            if item.platform != "x" or exc.code not in TRANSIENT_READ_ERRORS or not item.text or not item.url:
                raise
            # Only the saved post and explicitly captured relations are evidence
            # when the thread detail page is unavailable.
            saved = ADAPTERS["x"].material(material if isinstance(material, Mapping) else {}, item)
            return {**saved, "sourceScope": "saved_feed"}

    def observe(self, platform: str, account_id: str, destination: str,
                interest: str = "", model: ModelBridge | None = None, *,
                model_reservation: tuple[int, str] | None = None, public_action=None) -> list[Activity]:
        if platform not in ADAPTERS:
            raise SocialError("platform_invalid", "不支持此社交平台。")
        destination = _destination(destination)
        feedback = self.store.recent_feedback(platform, account_id, destination) if model else []
        criteria = hashlib.sha256(json.dumps([interest, feedback], ensure_ascii=False).encode()).hexdigest()
        feed_error = None
        try:
            discovered = self.discover(platform, account_id)
        except SocialError as exc:
            if exc.code not in TRANSIENT_READ_ERRORS:
                raise
            # A temporary feed outage still leaves authorized captured material
            # usable. Report the outage after checkpointing work so discovery retries.
            discovered, feed_error = [], exc
        fresh = {item.item_id: item for item in self.store.ingest(
            platform, account_id, discovered, self.now(), destination=destination, criteria=criteria)}
        cards, selected = self.store.recommendation_candidates(platform, account_id, destination, self.now(), criteria)
        def reserve_model():
            nonlocal model_reservation
            if model_reservation:
                quota, reservation_id = model_reservation
                self.store.reserve_quota(platform, account_id, "model", quota, self.now(), reservation_id)
                model_reservation = None

        error = None
        unselected = [card for card in cards if card.item_id not in selected]
        if model is not None and unselected:
            reserve_model()
            try:
                choices = set(islice(model.select(platform, unselected, _text(interest, 1000)), MAX_ITEMS))
            except Exception:
                error = SocialError("model_selection", "模型筛选暂时不可用。")
                self.store.defer_candidates(platform, account_id, destination, unselected, self.now() + 2)
            else:
                choices.intersection_update(card.item_id for card in unselected)
                self.store.record_selection(platform, account_id, destination, criteria, unselected, choices)
                selected.update(choices)
        for card in cards:
            if model is not None and card.item_id not in selected:
                continue
            item = self.store.item(platform, account_id, card.item_id)
            if item is None:
                continue
            if model is not None:
                try:
                    material = self._observation_material(account_id, item)
                    item = self._summarize(item, material, interest, model, before_model=reserve_model)
                except QuotaExceeded:
                    raise
                except SocialError as exc:
                    if exc.code in {"login_required", "session_changed", "quiet_hours", "destination_unauthorized", "browser_identity"}:
                        raise
                    missing = exc.code == "material_unavailable"
                    self.store.defer_candidates(platform, account_id, destination, [card], self.now() + (60 if missing else 2))
                    if not missing:
                        error = error or exc
                    continue
            # Commit each successful summary together with the QQ outbox and
            # optional public job before reading the next video's detail page.
            self.store.ingest_and_enqueue(platform, account_id, [item], {item.item_id}, destination,
                                          self.now(), public_action=public_action)
            if item.item_id in fresh:
                fresh[item.item_id] = item
        if error is not None:
            raise error
        if feed_error is not None:
            raise feed_error
        return list(fresh.values())

    def deliver_due(self, limit: int = 20) -> int:
        sent = 0
        for row in self.store.claim_due(self.now(), limit):
            item = self.store.item(row["platform"], row["accountId"], row["itemId"])
            if item is None:
                self.store.mark_delivery(row, False, "活动内容已不存在。", self.now())
                continue
            try:
                receipt = self._deliver_one(row, item)
                if receipt is not True and not (isinstance(receipt, Mapping) and receipt.get("ok") is True):
                    raise SocialError("delivery_unconfirmed", "QQ 没有确认消息已送达。")
            except Exception as exc:  # delivery is retried by durable outbox
                self.store.mark_delivery(row, False, exc, self.now())
            else:
                self.store.mark_delivery(row, True, now=self.now())
                sent += 1
        self.store.reclaim_video_frames()
        return sent

    async def deliver_due_async(self, limit: int = 20) -> int:
        """Deliver through an async QQ worker without changing the sync path."""
        sent = 0
        for row in self.store.claim_due(self.now(), limit):
            item = self.store.item(row["platform"], row["accountId"], row["itemId"])
            if item is None:
                self.store.mark_delivery(row, False, "活动内容已不存在。", self.now())
                continue
            try:
                receipt = self._deliver_one(row, item)
                if inspect.isawaitable(receipt):
                    receipt = await receipt
                if receipt is not True and not (isinstance(receipt, Mapping) and receipt.get("ok") is True):
                    raise SocialError("delivery_unconfirmed", "QQ 没有确认消息已送达。")
            except Exception as exc:
                self.store.mark_delivery(row, False, exc, self.now())
            else:
                self.store.mark_delivery(row, True, now=self.now())
                sent += 1
        self.store.reclaim_video_frames()
        return sent

    def _execute_job(self, job: Mapping[str, Any], model: ModelBridge | None,
                     delivery: Callable[[int], Any] | None) -> Mapping[str, Any] | int | None:
        payload = job["payload"] if isinstance(job["payload"], Mapping) else {}
        execution_id = _execution_id(payload.get("executionId"))
        if job["kind"] == "observe":
            quota = _quota_value(payload.get("quota", 1))
            mode = payload.get("autoAction")
            public_action = None
            if model is not None and job["platform"] == "bilibili" and mode in ("comment", "share", "mention"):
                public_action = dict(action=mode, mainUid=payload.get("mainUid", ""), quota=quota)
            if model is None:
                self.store.reserve_quota(job["platform"], job["accountId"], "browser", quota, self.now(),
                                         f"{job['id']}:{execution_id}:browser")
            self.observe(job["platform"], job["accountId"], str(payload.get("destination", "")),
                         str(payload.get("interest", "")), model,
                         model_reservation=(quota, f"{job['id']}:{execution_id}:model"), public_action=public_action)
            return None
        if job["kind"] == "debrief":
            if model is None:
                raise SocialError("model_unavailable", "社交总结需要模型。")
            item_id = _item_id(str(payload.get("itemId", "")))
            destination = _destination(str(payload.get("destination", "")))
            self.store.reserve_quota(job["platform"], job["accountId"], "model",
                                     _quota_value(payload.get("quota", 1)), self.now(),
                                     f"{job['id']}:{execution_id}:debrief")
            processed = self.debrief(job["platform"], job["accountId"], item_id,
                                     str(payload.get("interest", "")), model)
            self.store.ingest_and_enqueue(job["platform"], job["accountId"], [processed],
                                          {item_id}, destination, self.now())
            return None
        if job["kind"] == "deliver":
            if delivery is None:
                raise SocialError("job_invalid", "异步社交调度需要异步投递入口。")
            return delivery(max(1, int(payload.get("limit", 20))))
        if job["kind"] in ("action", "auto_action"):
            item = self.store.item(job["platform"], job["accountId"], str(payload.get("itemId", "")))
            if item is None:
                raise SocialError("item_missing", "社交活动内容已不存在。")
            checking = payload.get("reconcileOnly") is True
            public_write = job["platform"] == "bilibili" and payload.get("action") in ("comment", "share", "mention")
            def reserve_action(when):
                self.store.reserve_quota(job["platform"], job["accountId"], "action",
                                         _quota_value(payload.get("quota", 1)), when,
                                         f"{job['id']}:{execution_id}:action", per_day=public_write)

            started = self.now()
            if not checking:
                reserve_action(started)
            if job["kind"] == "auto_action" and "text" not in payload:
                if model is None or job["platform"] != "bilibili":
                    raise SocialError("model_unavailable", "公开操作需要可用的视频材料和模型。")
                draft = model.public_draft(item)
                with self.store.db:
                    if not draft:
                        self.store.db.execute("UPDATE social_jobs SET status='cancelled',last_error='' WHERE id=?",
                                              (job["id"],))
                        return None
                    payload = {**payload, "text": draft}
                    job["payload"] = payload
                    self.store.db.execute("UPDATE social_jobs SET payload=? WHERE id=?",
                                          (_job_payload(payload)[1], job["id"]))
            dispatch_at = self.now()
            if public_write and not checking and self.store._day(dispatch_at) != self.store._day(started):
                reserve_action(dispatch_at)
            receipt = self.action(job["platform"], job["accountId"], item,
                                  str(payload.get("action", "")), str(payload.get("text", "")),
                                  f"job:{job['id']}:{execution_id}",
                                  str(payload.get("mainUid", "")) or None, reconcile_only=checking)
            if not isinstance(receipt, Mapping) or receipt.get("ok") is not True:
                if job["platform"] == "bilibili" and payload.get("action") in PUBLIC_ACTIONS:
                    raise SocialError("publication_uncertain", "等待核对平台发布回执。")
                raise SocialError("action_unconfirmed", "平台没有确认操作已完成。")
            remote_id = receipt.get("platformId")
            if isinstance(remote_id, str) and re.fullmatch(r"[1-9][0-9]{0,19}", remote_id):
                job["payload"] = {**payload, "platformId": remote_id}
                with self.store.db:
                    self.store.db.execute("UPDATE social_jobs SET payload=? WHERE id=?",
                                          (_job_payload(job["payload"])[1], job["id"]))
            return receipt
        raise SocialError("job_invalid", "未知的社交调度任务。")

    def _finish_scheduled_job(self, job: Mapping[str, Any], payload: Mapping[str, Any]) -> None:
        interval = payload.get("intervalSeconds")
        if isinstance(interval, int) and 60 <= interval <= 7 * 24 * 60 * 60:
            self.store.reschedule_job(job, self.now() + interval)
        else:
            self.store.finish_job(job, True, now=self.now())

    def run_once(self, model: ModelBridge | None = None, limit: int = 20) -> dict[str, int]:
        """Run a bounded batch of persisted jobs and recover on the next boot."""
        completed = failed = 0
        for job in self.store.claim_due_jobs(self.now(), limit):
            payload = job["payload"] if isinstance(job["payload"], Mapping) else {}
            try:
                self._execute_job(job, model, self.deliver_due)
            except QuotaExceeded:
                self.store.defer_for_quota(job, self.now())
            except Exception as exc:
                code = exc.code if isinstance(exc, SocialError) else "platform_job_failed"
                self.store.finish_job(job, False, code, self.now())
                failed += 1
            else:
                self._finish_scheduled_job(job, payload)
                completed += 1
        self.store.reclaim_video_frames()
        return {"completed": completed, "failed": failed}

    async def run_once_async(self, model: ModelBridge | None = None, limit: int = 20) -> dict[str, int]:
        """Run scheduled jobs with an async QQ delivery bridge."""
        completed = failed = 0
        for job in self.store.claim_due_jobs(self.now(), limit):
            payload = job["payload"] if isinstance(job["payload"], Mapping) else {}
            try:
                if job["kind"] == "deliver":
                    await self.deliver_due_async(max(1, int(payload.get("limit", 20))))
                else:
                    self._execute_job(job, model, None)
            except QuotaExceeded:
                self.store.defer_for_quota(job, self.now())
            except Exception as exc:
                code = exc.code if isinstance(exc, SocialError) else "platform_job_failed"
                self.store.finish_job(job, False, code, self.now())
                failed += 1
            else:
                self._finish_scheduled_job(job, payload)
                completed += 1
        self.store.reclaim_video_frames()
        return {"completed": completed, "failed": failed}
