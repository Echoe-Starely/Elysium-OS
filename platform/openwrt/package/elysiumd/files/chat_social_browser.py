"""Account-bound social observations using a dedicated native Firefox profile."""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path

from chat_browser_login import BrowserError, Firefox


HOME = {"x": "https://x.com/home", "bilibili": "https://www.bilibili.com/"}
LOGIN = {"x": "https://x.com/i/flow/login",
         "bilibili": "https://passport.bilibili.com/login?gourl=https%3A%2F%2Fwww.bilibili.com%2F"}
ORIGINS = {"x": {"https://x.com"},
           "bilibili": {"https://www.bilibili.com", "https://passport.bilibili.com"}}
IDS = {"x": r"[1-9]\d{0,19}", "bilibili": r"BV[A-Za-z0-9]{10}"}
ITEM_URL = {"x": "https://x.com/i/status/{}", "bilibili": "https://www.bilibili.com/video/{}/"}
OBSERVE = Path(__file__).with_name("chat_social_page.js").read_text(encoding="utf-8")
PAGE = "return (" + OBSERVE + ")(...arguments)"
ASYNC_PAGE = ("const done=arguments[arguments.length-1]; Promise.resolve((" + OBSERVE +
              ")(...Array.from(arguments).slice(0,-1))).then(done,()=>done(null))")
CONVERT_VIDEO_IMAGE = """
const done = arguments[arguments.length - 1];
const bytes = Uint8Array.from(atob(arguments[0]), c => c.charCodeAt(0));
createImageBitmap(new Blob([bytes], {type:'image/png'})).then(bitmap => {
    const scale = Math.min(1, 480 / Math.max(bitmap.width, bitmap.height));
    const canvas = document.createElement('canvas');
    canvas.width = Math.max(1, Math.round(bitmap.width * scale));
    canvas.height = Math.max(1, Math.round(bitmap.height * scale));
    canvas.getContext('2d').drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    bitmap.close();
    done(canvas.toDataURL('image/jpeg', .72));
}).catch(() => done(null));
"""
PUBLISH = ("const done=arguments[arguments.length-1]; (" +
           Path(__file__).with_name("chat_social_publish.js").read_text(encoding="utf-8") +
           ")(...Array.from(arguments).slice(0,-1)).then(done,()=>done(null))")
METHODS = {"login", "loginFrame", "loginInput", "refresh", "snapshot", "material", "action"}


class SocialBrowser:
    """One live Firefox process within the jail memory limit, reusable across accounts."""

    def __init__(self, ports, root=Path("/run/elysium-browser-profiles"), driver=Firefox,
                 clock=time.monotonic, sleep=time.sleep):
        self.ports, self.root, self.driver = ports, root, driver
        self.clock, self.sleep = clock, sleep
        self.current = self.browser = None
        self.login_until = 0
        self.signed_out = False

    def close(self):
        try:
            if self.browser:
                self.browser.close()
        finally:
            self.current = self.browser = None
            self.login_until = 0
            self.signed_out = False

    def _account(self, platform, account):
        # The native Unix socket inside profile/ must fit Linux sockaddr_un.sun_path.
        name = hashlib.sha256((platform + "\0" + account).encode("ascii")).hexdigest()[:40]
        directory = self.root / name
        profile = directory / "profile"
        for path in (directory, profile):
            path.mkdir(mode=0o700, exist_ok=True)
            info = path.lstat()
            if path.is_symlink() or os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
                raise BrowserError("browser_identity")
        return directory, profile

    def _open(self, platform, account, profile):
        if self.current == (platform, account) and self.browser.process.poll() is None:
            return False
        if self.current != (platform, account) and self.clock() < self.login_until:
            raise BrowserError("browser_login_busy")
        self.close()
        self.browser = self.driver(profile, ORIGINS[platform], self.ports[platform])
        self.browser.start()
        self.current = (platform, account)
        return True

    def _navigate(self, url):
        self.browser.surface = self.browser.frame_id = None
        self.browser.rpc("WebDriver:Navigate", {"url": url})

    def _observe(self, operation, ident=None):
        return self.browser.script(PAGE, self.current[0], operation, ident)

    def _wait(self, operation, ident=None, seconds=5):
        if operation == "identity" and self.current[0] == "bilibili":
            visible = self._observe(operation, ident)
            status = self.browser.async_script(ASYNC_PAGE, "bilibili", "accountStatus", None) or {}
            self.signed_out = status.get("signedOut") is True
            authorized = status.get("identity")
            return authorized if authorized and (not visible or visible == authorized) else None
        until = self.clock() + seconds
        while True:
            result = self._observe(operation, ident)
            if result or self.clock() >= until:
                return result
            self.sleep(.25)

    @staticmethod
    def _record(directory):
        try:
            data = json.loads((directory / "grant.json").read_text(encoding="ascii"))
        except FileNotFoundError:
            return {}
        if (not isinstance(data, dict) or not isinstance(data.get("sessionId"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", data["sessionId"])
                or not isinstance(data.get("identity"), str)
                or not re.fullmatch(r"[A-Za-z0-9_]{1,20}", data["identity"])):
            raise BrowserError("browser_session_invalid")
        return {"identity":data["identity"], "sessionId":data["sessionId"]}

    @staticmethod
    def _grant(directory, identity, record):
        if record.get("identity") != identity:
            record = {"identity": identity, "sessionId": secrets.token_hex(32)}
            staging = directory / "grant.new"
            fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as target:
                json.dump(record, target)
                target.flush()
                os.fsync(target.fileno())
            os.replace(staging, directory / "grant.json")
        return {"phase": "authorized", **record}

    def _login(self, method, platform, params, directory, record, opened):
        # A stale input must never reopen a profile and reach an unseen document.
        if method != "login" and (opened or self.clock() >= self.login_until):
            raise BrowserError("login_required")
        if method == "loginFrame":
            self.login_until = self.clock() + 600
            return self.browser.frame()
        if method == "loginInput":
            action = params.get("input")
            if not isinstance(action, dict):
                raise BrowserError("browser_request")
            self.login_until = self.clock() + 600
            return self.browser.act(action)
        fresh = opened or self.clock() >= self.login_until
        if fresh:
            self._navigate(HOME[platform])
        self.signed_out = False
        identity = self._wait("identity", seconds=2 if fresh else 0)
        if identity:
            self.login_until = 0
            return self._grant(directory, identity, record)
        if fresh and not (self.signed_out or self._observe("signedOut")):
            raise BrowserError("browser_unavailable")
        if fresh:
            self._navigate(LOGIN[platform])
        self.login_until = self.clock() + 600
        return {"phase": "authorization_pending"}

    def request(self, method, params):
        if method not in METHODS or not isinstance(params, dict):
            raise BrowserError("browser_request")
        platform, account = params.get("platform"), params.get("accountId")
        if (not isinstance(platform, str) or platform not in HOME or not isinstance(account, str)
                or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", account)):
            raise BrowserError("browser_request")
        directory, profile = self._account(platform, account)
        record = self._record(directory)
        if not method.startswith("login"):
            token = params.get("sessionId")
            if (not isinstance(token, str) or not re.fullmatch(r"[a-f0-9]{64}", token)
                    or not hmac.compare_digest(token, record.get("sessionId", ""))):
                raise BrowserError("login_required")
            if self.clock() < self.login_until:
                raise BrowserError("browser_login_busy")
        try:
            opened = self._open(platform, account, profile)
            if method.startswith("login"):
                return self._login(method, platform, params, directory, record, opened)
            return self._read(platform, method, params, record, directory)
        except (OSError, EOFError, UnicodeError, ValueError):
            self.close()
            raise BrowserError("browser_unavailable") from None
        except BrowserError as exc:
            if str(exc) in {"browser_action", "browser_unavailable", "browser_identity", "browser_protocol"}:
                self.close()
            raise

    def _check_page_identity(self, record):
        self.signed_out = False
        observed = self._wait("identity")
        if not observed and not (self.signed_out or self._observe("signedOut")):
            raise BrowserError("browser_unavailable")
        if observed != record["identity"]:
            raise BrowserError("login_required")

    def _read(self, platform, method, params, record, directory):
        ident = params.get("itemId")
        action = method == "action"
        if action:
            payload = params.get("payload")
            if not isinstance(payload, dict) or not isinstance(payload.get("item"), dict):
                raise BrowserError("browser_request")
            if platform != "bilibili" or params.get("name") not in {"watch", "comment", "share", "mention"}:
                raise BrowserError("action_unavailable")
            ident = payload["item"].get("itemId")
        if action or method == "material":
            if not isinstance(ident, str) or not re.fullmatch(IDS[platform], ident):
                raise BrowserError("browser_request")
            url = ITEM_URL[platform].format(ident)
        else:
            url = HOME[platform]
        self._navigate(url)
        self._check_page_identity(record)
        if method == "refresh":
            return {"phase": "authorized", **record}
        if method == "snapshot":
            result = self._wait("snapshot")
            if result and result.get("changedTab"):
                self._navigate(url)
                self._check_page_identity(record)
                result = self._wait("snapshot")
            if not result or not isinstance(result.get("items"), list):
                raise BrowserError("feed_unavailable")
            if platform == "x":
                result = self._following(result)
                self._check_page_identity(record)
            return result
        if platform == "x":
            result = self._wait("material", ident)
            if not result:
                raise BrowserError("material_unavailable")
            return result
        if action and params["name"] != "watch":
            return self._publish(params["name"], payload, record["identity"], directory)
        started = self._wait("play", ident)
        if not started:
            raise BrowserError("playback_unavailable")
        if action:
            until = self.clock() + 5
            while self.clock() < until:
                self.sleep(.3)
                playback = self._observe("playback", ident)
                if playback and (playback["at"] > started["at"] + 2
                                 or playback.get("ended") and playback["at"] > started["at"]):
                    return {"ok": True, "action": "watch", "at": playback["at"]}
            raise BrowserError("playback_unavailable")
        result = self._wait("material", ident)
        if not result:
            raise BrowserError("material_unavailable")
        if not result["subtitles"]:
            track = self.browser.async_script(ASYNC_PAGE, platform, "captions", ident)
            if track and track.get("subtitles"):
                result.update(track)
        if not result["subtitles"]:
            if not result["frames"]:
                frame = self._video_frame(ident)
                if frame:
                    result["frames"].append(frame)
            for fraction in (.25, .5, .8):
                target = self.browser.script(PAGE, platform, "seek", ident, fraction)
                if not target:
                    break
                sample = self._wait("material", ident, seconds=1.5)
                if not sample:
                    continue
                frame = sample["frames"][0] if sample["frames"] else self._video_frame(ident)
                if frame and abs(frame["at"] - target["at"]) < 3:
                    result["frames"].append(frame)
        if not result["subtitles"] and not result["frames"]:
            raise BrowserError("material_unavailable")
        return result

    def _following(self, first):
        # Firefox mounts only a window of X timeline cards at a time. Copy each window
        # before scrolling so a card recycled by X still reaches the worker.
        rows = {row["id"]: row for row in first["items"]}
        deadline = self.clock() + 7
        for step in range(9):
            movement = "newFollowing" if step == 0 else "scrollFollowing"
            if not rows or len(rows) >= 100 or self.clock() >= deadline:
                break
            if not self._observe(movement):
                if step == 0:
                    continue
                break
            before = len(rows)
            settle = min(deadline, self.clock() + 1.5)
            while self.clock() < settle:
                self.sleep(.15)
                page = self._observe("snapshot")
                if page and page.get("changedTab"):
                    raise BrowserError("feed_unavailable")
                for row in (page or {}).get("items", []):
                    rows.setdefault(row["id"], row)
                    if len(rows) == 100:
                        break
                if len(rows) != before:
                    break
            if len(rows) == before and step != 0:
                break
        return {**first, "items":list(rows.values())}

    def _video_frame(self, ident):
        target = self._observe("frameTarget", ident)
        if not target:
            return None
        reference = target["element"].get("element-6066-11e4-a52e-4f735466cecf")
        if not isinstance(reference, str) or not reference:
            return None
        # An element screenshot works with cross-origin video where a content canvas is tainted.
        image = self.browser.rpc("WebDriver:TakeScreenshot", {"id":reference, "full":False,
                                 "scroll":True, "hash":False})["value"]
        if not isinstance(image, str) or not image.startswith("iVBOR") or len(image) > 4_000_000:
            return None
        data = self.browser.async_script(CONVERT_VIDEO_IMAGE, image)
        if isinstance(data, str) and data.startswith("data:image/jpeg;base64,") and len(data) < 348000:
            return {"dataUrl":data, "at":target["at"]}
        return None

    def _publish(self, name, payload, identity, directory):
        key = payload.get("requestId")
        reconcile_only = payload.get("reconcileOnly", False)
        incoming = payload["item"]
        if (not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,192}", key)
                or not isinstance(reconcile_only, bool)):
            raise BrowserError("browser_request")
        item = {"itemId": incoming["itemId"]}
        if name == "share":
            value = incoming.get("message", "")
            if not isinstance(value, str) or len(value) > 280:
                raise BrowserError("browser_request")
            item["message"] = value
        else:
            value = incoming.get("text")
            if not isinstance(value, str) or not value.strip() or len(value) > 1000:
                raise BrowserError("browser_request")
            item["text"] = value
        if name == "mention":
            uid = incoming.get("targetUid")
            if not isinstance(uid, str) or not re.fullmatch(r"[1-9]\d{0,19}", uid):
                raise BrowserError("browser_request")
            item["targetUid"] = uid
        signature = hashlib.sha256(json.dumps([identity, name, item], sort_keys=True).encode()).hexdigest()
        database = sqlite3.connect(directory / "publications.sqlite", timeout=2)
        try:
            database.execute("CREATE TABLE IF NOT EXISTS publications (request_id TEXT PRIMARY KEY, "
                             "signature TEXT NOT NULL, plan TEXT NOT NULL, status TEXT NOT NULL, receipt TEXT)")
            row = database.execute("SELECT signature,plan,status,receipt FROM publications WHERE request_id=?",
                                   (key,)).fetchone()
            if row:
                old_signature, prepared, status, receipt = row
                if not hmac.compare_digest(old_signature, signature):
                    raise BrowserError("publication_conflict")
                if status == "confirmed":
                    return json.loads(receipt)
                if status == "rejected":
                    raise BrowserError("publication_rejected")
                plan = json.loads(prepared)
                operation = "reconcile"
            else:
                if reconcile_only or database.execute(
                        "SELECT 1 FROM publications WHERE signature=? AND status='submitted' LIMIT 1",
                        (signature,)).fetchone():
                    raise BrowserError("publication_uncertain")
                plan = self.browser.async_script(PUBLISH, "prepare", name, item, identity, None)
                if not isinstance(plan, dict) or not isinstance(plan.get("before"), list):
                    raise BrowserError("publication_unavailable")
                with database:
                    database.execute("INSERT INTO publications VALUES (?,?,?,'submitted',NULL)",
                                     (key, signature, json.dumps(plan)))
                operation = "submit"
            try:
                result = self.browser.async_script(PUBLISH, operation, name, item, identity, plan)
            except (BrowserError, OSError, EOFError, ValueError):
                self.close()
                raise BrowserError("publication_uncertain") from None
            if isinstance(result, dict) and result.get("rejected") is True:
                with database:
                    database.execute("UPDATE publications SET status='rejected' WHERE request_id=?", (key,))
                raise BrowserError("publication_rejected")
            remote_id = result.get("id") if isinstance(result, dict) else None
            if not isinstance(remote_id, str) or not re.fullmatch(r"[1-9]\d{0,19}", remote_id):
                if isinstance(result, dict):
                    hint = result.get("pendingId")
                    cursor = result.get("cursor")
                    candidate = result.get("candidate")
                    if operation == "submit" and isinstance(hint, str) and re.fullmatch(r"[1-9]\d{0,19}", hint):
                        plan["pendingId"] = hint
                    elif operation == "reconcile" and result.get("ambiguous") is True:
                        plan["ambiguous"] = True
                    elif operation == "reconcile" and isinstance(cursor, str) and re.fullmatch(r"[A-Za-z0-9_/+=:-]{0,160}", cursor):
                        plan["cursor"] = cursor
                        plan["candidate"] = candidate if isinstance(candidate, str) and re.fullmatch(r"[1-9]\d{0,19}", candidate) else ""
                    try:
                        with database:
                            database.execute("UPDATE publications SET plan=? WHERE request_id=?", (json.dumps(plan), key))
                    except sqlite3.Error:
                        pass  # The previously committed submit reservation still prohibits a resend.
                raise BrowserError("publication_uncertain")
            receipt = {"ok": True, "action": name, "platformId": remote_id, "requestId": key,
                       "itemId": item["itemId"], "confirmedBy": operation}
            if name == "mention":
                receipt["targetUid"] = item["targetUid"]
            try:
                with database:
                    database.execute("UPDATE publications SET status='confirmed',receipt=? WHERE request_id=?",
                                     (json.dumps(receipt), key))
            except sqlite3.Error:
                raise BrowserError("publication_uncertain") from None
            return receipt
        finally:
            database.close()
