"""QQ private delivery for an explicitly configured social scheduler."""
import hashlib
import re
import secrets

from chat_social_bridge import BridgeError, QQDeliveryBridge


def _message_id(value):
    if type(value) in (str, int) and re.fullmatch(r"-?[1-9][0-9]{0,19}", str(value)):
        return str(value)
    return ""


def _digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _wire_text(text, marker):
    # Worker history stores 4,000 characters. Keep the source and receipt
    # reference intact so the recorded message can be reconciled after a crash.
    suffix = "\n" + marker
    body, separator, source = text.rpartition("\n")
    if separator and source.startswith(("https://", "http://")):
        suffix = "\n" + source + suffix
    else:
        body = text
    return body[:4000 - len(suffix)].rstrip() + suffix


class WorkerQQDelivery(QQDeliveryBridge):
    """Use on the QQ worker loop. main_binding() reads the current (bot, main) grant.

    The worker owns the SQLite transaction immediately before the OneBot call.
    Once that transaction commits, an absent receipt permits only history
    reconciliation. NapCat's private send does not accept an idempotency key.
    """

    def __init__(self, worker, main_binding):
        self.worker = worker
        self.main_binding = main_binding
        self.db = worker.history.db
        with self.db:
            self.db.execute("""CREATE TABLE IF NOT EXISTS social_qq_receipts (
                delivery_id TEXT PRIMARY KEY, account TEXT NOT NULL, target TEXT NOT NULL,
                marker TEXT NOT NULL, body_digest TEXT NOT NULL, message_id TEXT NOT NULL DEFAULT '',
                history_cursor TEXT NOT NULL DEFAULT '0')""")
        super().__init__(self._state, self._send, authorize=self._allowed)

    def _state(self):
        state = self.worker.reply_status()["qq"]
        binding = self.main_binding()
        main = binding[1] if isinstance(binding, tuple) and len(binding) == 2 and binding[0] == state.get("accountId") else ""
        return dict(state, mainAccountId=main)

    def _allowed(self, kind, target):
        state = self._state()
        return (kind == "private" and state["phase"] == "online" and target == state["mainAccountId"]
                and self.worker.authorized(kind, target))

    async def __call__(self, key, destination, platform, item):
        try:
            return await super().__call__(key, destination, platform, item)
        except Exception as exc:
            if isinstance(exc, BridgeError) and exc.code in ("delivery_pending", "delivery_binding_changed"):
                raise
            # Distinguish a pre-dispatch error from a dropped response, a
            # failure to persist the QQ receipt, or unavailable history.
            if isinstance(key, str) and self.db.execute(
                    "SELECT 1 FROM social_qq_receipts WHERE delivery_id=?", (key,)).fetchone():
                raise BridgeError("delivery_pending", "QQ 已提交，正在等待核对主号回执。") from exc
            if isinstance(exc, OSError) or getattr(exc, "code", "") in (
                    "qq_offline", "qq_interrupted", "qq_timeout", "qq_action_failed"):
                raise BridgeError("delivery_unavailable", "QQ 尚未提交，将在连接恢复后重试。") from exc
            raise

    async def reconcile(self, key, destination, platform, item):
        if not self.db.execute("SELECT 1 FROM social_qq_receipts WHERE delivery_id=?", (key,)).fetchone():
            raise BridgeError("delivery_pending", "缺少原 QQ 投递记录，等待恢复核对。")
        return await self(key, destination, platform, item)

    async def _send(self, kind, target, text, key):
        worker = self.worker
        bot, revision = worker.account, worker.revision

        def current():
            return worker.account == bot and worker.revision == revision and self._allowed(kind, target)

        row = self.db.execute("""SELECT account,target,marker,body_digest,message_id,history_cursor
                               FROM social_qq_receipts WHERE delivery_id=?""", (key,)).fetchone()
        if row:
            if (row[0], row[1]) != (bot, target):
                raise BridgeError("delivery_binding_changed", "此投递已绑定其他 QQ 账号或会话。")
            if row[4]:
                return {"ok": True, "messageId": row[4]}
            marker, digest, cursor = row[2], row[3], row[5]
        else:
            marker = "投递编号 " + secrets.token_hex(12)
            body = _wire_text(text, marker)
            digest, cursor = _digest(body), "0"

            def reserve():
                inserted = self.db.execute("""INSERT OR IGNORE INTO social_qq_receipts
                    (delivery_id,account,target,marker,body_digest) VALUES(?,?,?,?,?)""",
                                           (key, bot, target, marker, digest))
                if inserted.rowcount != 1:
                    raise BridgeError("delivery_pending", "此投递已提交，等待核对回执。")

            await worker.send(kind, target, body, revision, automatic=True,
                              guard=current, reserve_external_delivery=reserve)

        messages = self.db.execute("""SELECT id,text FROM messages WHERE account=? AND kind='private'
            AND target=? AND direction='outgoing' AND sender_id=? AND substr(text,-?)=?""",
                                   (bot, target, bot, len(marker), marker))
        ident = next((_message_id(msg[0]) for msg in messages if _digest(msg[1]) == digest), "")
        if not ident:
            ident = await self._history_receipt(bot, target, key, cursor, marker, digest, current)
        with self.db:
            self.db.execute("UPDATE social_qq_receipts SET message_id=? WHERE delivery_id=?", (ident, key))
        return {"ok": True, "messageId": ident}

    async def _history_receipt(self, bot, target, key, cursor, marker, digest, current):
        async def check():
            if not current() or (await self.worker.identity())[0] != bot or not current():
                raise BridgeError("destination_unauthorized", "QQ 身份或主号授权已变化。")

        # Advance through busy private conversations in bounded pages. A partial
        # or empty response is never proof that a prior dispatch failed.
        await check()
        seen = set()
        for _ in range(4):
            page = await self.worker.bot.call("get_friend_msg_history",
                                              {"user_id": target, "message_seq": cursor, "count": 50})
            await check()
            rows = page.get("messages") if isinstance(page, dict) else None
            if not isinstance(rows, list) or len(rows) > 50:
                raise BridgeError("delivery_pending", "QQ 历史回执暂不可用。")
            sequences = []
            for msg in rows:
                if not isinstance(msg, dict):
                    continue
                seq = str(msg.get("message_seq", ""))
                if re.fullmatch(r"[1-9][0-9]{0,19}", seq):
                    sequences.append(int(seq))
                sender = msg.get("sender")
                if (msg.get("message_type") != "private" or not isinstance(sender, dict)
                        or str(sender.get("user_id")) != bot or str(msg.get("self_id", bot)) != bot
                        or str(msg.get("target_id", target)) != target):
                    continue
                parts = msg.get("message")
                if not isinstance(parts, list) or len(parts) != 1 or not isinstance(parts[0], dict):
                    continue
                part = parts[0]
                data = part.get("data")
                if part.get("type") != "text" or not isinstance(data, dict):
                    continue
                text = data.get("text")
                if isinstance(text, str) and len(text) <= 4000 and text.endswith(marker) and _digest(text) == digest:
                    ident = _message_id(msg.get("message_id"))
                    if ident:
                        return ident
            oldest = str(min(sequences)) if sequences else "0"
            if len(rows) < 50 or oldest in (cursor, "0") or oldest in seen:
                cursor = "0"
                break
            seen.add(cursor)
            cursor = oldest
        with self.db:
            self.db.execute("UPDATE social_qq_receipts SET history_cursor=? WHERE delivery_id=?", (cursor, key))
        raise BridgeError("delivery_pending", "QQ 已提交，正在核对主号历史回执。")
