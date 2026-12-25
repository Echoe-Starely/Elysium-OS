"""Participation, scheduling and delivery rules for an OS-managed QQ session."""
import asyncio
import hashlib
import json
import math
import random
import re
import time
from typing import NamedTuple


class Job(NamedTuple):
    revision: int
    account: str
    kind: str
    target: str
    sender: str
    ident: str
    text: str
    spoken: str
    reason: str
    marker: int
    manual: int
    scheduled: bool = False

    @property
    def topic(self):
        return self.reason in ("idle", "main-contact")

    @property
    def optional(self):
        return self.reason != "direct" and not self.scheduled


def install(db):
    columns = {r[1] for r in db.execute("PRAGMA table_info(messages)")}
    with db:
        if "sender_id" not in columns:
            db.execute("ALTER TABLE messages ADD COLUMN sender_id TEXT NOT NULL DEFAULT ''")
            db.execute("UPDATE messages SET sender_id=target WHERE kind='private' AND direction='incoming'")
            db.execute("UPDATE messages SET sender_id=account WHERE direction='outgoing'")
        if "automatic" not in columns:
            db.execute("ALTER TABLE messages ADD COLUMN automatic INTEGER NOT NULL DEFAULT 0")
        db.executescript("""
            CREATE INDEX IF NOT EXISTS recent_speakers ON messages(account,kind,target,sender_id,ts);
            CREATE TABLE IF NOT EXISTS chat_topic_day(account TEXT, day TEXT, attempts INTEGER,
                confirmed INTEGER, last_attempt INTEGER, PRIMARY KEY(account,day));
            CREATE TABLE IF NOT EXISTS chat_topic_attempt(account TEXT, kind TEXT, target TEXT,
                ts INTEGER, PRIMARY KEY(account,kind,target));
            CREATE TABLE IF NOT EXISTS chat_scheduled_slot(account TEXT, day TEXT, slot TEXT,
                PRIMARY KEY(account,day,slot));
            CREATE TABLE IF NOT EXISTS chat_main_interval(account TEXT PRIMARY KEY, target TEXT NOT NULL,
                minutes INTEGER NOT NULL, next_due INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS chat_turn_memory(account TEXT, kind TEXT, target TEXT, speaker TEXT,
                trigger TEXT, request TEXT, reply TEXT, ts INTEGER, PRIMARY KEY(account,kind,target,trigger));
            CREATE INDEX IF NOT EXISTS chat_person_memory ON chat_turn_memory(account,speaker,ts);
        """)


def day(ts):
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def quiet_at(rules, timestamp):
    if not rules.get("quietHours"):
        return False
    start, end = rules["quietStart"], rules["quietEnd"]
    local = time.strftime("%H:%M", time.localtime(timestamp))
    return start <= local < end if start < end else local >= start or local < end


def main_cap(account, date):
    return 2 + (hashlib.sha256((account + date).encode()).digest()[0] % 2)


def confirmed_main(db, account, target, ts):
    db.execute("""INSERT INTO chat_topic_day VALUES(?,?,0,1,?)
                  ON CONFLICT(account,day) DO UPDATE SET confirmed=confirmed+1""", (account, day(ts), ts))
    db.execute("UPDATE chat_main_interval SET next_due=max(next_due, ? + minutes*60) WHERE account=? AND target=?",
               (ts,account,target))


def saved_turn(db, job, answer):
    if job.topic or not job.sender or not answer:
        return
    with db:
        db.execute("""INSERT INTO chat_turn_memory VALUES(?,?,?,?,?,?,?,?)
            ON CONFLICT(account,kind,target,trigger) DO UPDATE SET reply=excluded.reply,ts=excluded.ts""",
                   (job.account, job.kind, job.target, job.sender, job.ident, job.text[:1500], answer[:4000], int(time.time())))
        db.execute("""DELETE FROM chat_turn_memory WHERE account=? AND rowid IN
            (SELECT rowid FROM chat_turn_memory WHERE account=? ORDER BY ts DESC,rowid DESC LIMIT -1 OFFSET 2000)""",
                   (job.account, job.account))


def memories(db, job, authorized):
    if not job.sender:
        return []
    rows = db.execute("""SELECT kind,target,speaker,request,reply,ts FROM chat_turn_memory WHERE account=?
        AND speaker=? AND NOT(kind=? AND target=?) ORDER BY ts DESC,rowid DESC LIMIT 80""",
                      (job.account, job.sender, job.kind, job.target))
    allowed = [dict(r) for r in rows if authorized(r["kind"], r["target"])
               and (job.kind == "private" or r["kind"] == "group")][:4]
    if not allowed:
        return []
    return [{"role": "user", "content": json.dumps({"type":"confirmed_conversation_history",
             "records":list(reversed(allowed))}, ensure_ascii=False)}]


def context_for_topic(db, job, count):
    rows = db.execute("""SELECT sender_id,sender,direction,text,ts FROM messages WHERE account=? AND kind=? AND target=?
        ORDER BY rowid DESC LIMIT ?""", (job.account, job.kind, job.target, count)).fetchall()
    return [{"role":"user", "content":json.dumps({"type":"recent_qq_conversation", "messages":
            [dict(r, text=r["text"][:1200]) for r in reversed(rows)]}, ensure_ascii=False)}] if rows else []


def conversation_context(db, job):
    window = 90 if job.reason == "interject" else 300
    rows = db.execute("""SELECT sender_id,sender,direction,text FROM messages
        WHERE account=? AND kind=? AND target=? AND ts>=? AND rowid<?
        AND (?='interject' OR sender_id=? OR direction='outgoing')
        ORDER BY rowid DESC LIMIT 12""",
        (job.account, job.kind, job.target, time.time()-window, job.marker, job.reason, job.sender)).fetchall()
    if not rows:
        return []
    content = {"type":"current_qq_conversation", "messages":[dict(r, text=r["text"][:1200]) for r in reversed(rows)]}
    return [{"role":"user", "content":json.dumps(content, ensure_ascii=False)}]


def event_content(job, content, behavior):
    if job.reason == "direct" and not behavior.get("followUp"):
        return content
    # Operation metadata occupies a user content block. The system message contains
    # only the persona and instructions authored in the panel.
    meta = {"event":job.reason, "optional":job.optional, "followUp":bool(behavior.get("followUp")),
            "maxReplyCharacters":behavior.get("replyChars",4000)}
    meta["operation"] = {"idle":"start_conversation_topic", "main-contact":"start_conversation_topic",
                         "interject":"join_group_conversation", "continue":"continue_conversation",
                         "direct":"reply_to_message"}[job.reason]
    if job.scheduled:
        meta["operation"] = "send_scheduled_greeting"
    if job.optional:
        meta["silentResponse"] = "[SKIP]"
    record = json.dumps(meta, ensure_ascii=False)
    if job.topic:
        return record
    if isinstance(content, list):
        return [{"type":"text","text":record}] + content
    return record + "\n" + content


def apply_reasoning(request, mode):
    if mode not in ("quick", "auto", "deep"):
        return
    enabled = mode != "quick" and request.get("tool_choice") != "required" and not isinstance(request.get("tool_choice"), dict)
    request["thinking"] = {"type":"enabled" if enabled else "disabled"}
    if enabled:
        recent = [m["content"] for m in request["messages"] if m["role"] == "user"][-3:]
        greeting = re.compile(r"(你好|早上好|晚上好|晚安|早安|hi|hello|嗨)[！!。~～\s]*", re.I)
        simple = mode == "auto" and recent and all(isinstance(c,str) and greeting.fullmatch(c.strip()) for c in recent)
        request["reasoning_effort"] = "low" if simple else "high"
        if request.get("tools"):
            # Persisted assistant history lacks its private reasoning. Keep real tool
            # turns intact; replay prior public messages with their original attribution.
            request["messages"] = [
                {"role":"user","content":json.dumps({"type":"confirmed_assistant_history","text":m.get("content")}, ensure_ascii=False)}
                if m["role"] == "assistant" and not m.get("tool_calls") and "reasoning_content" not in m
                else m for m in request["messages"]]


def reply_parts(text, rules, available):
    b = rules.get("behavior") or {}
    total = b.get("replyChars",4000)
    out = text.strip()
    clipped = len(out) > total
    url_pattern = r"(?:https?://|www\.)[^\s<>，。！？；“”《》]+"
    if clipped:
        end = total-1
        for url in re.finditer(url_pattern,out):
            if url.start() < end < url.end():
                end = url.start()
                break
        before = out[:end].rstrip()
        if before.count("```") % 2:
            before = before[:before.rfind("```")].rstrip()
        out = (before+"…") if before else ""
    if not out or available == 0:
        return [], clipped or bool(out)
    if not rules.get("splitReplies") or "`" in out:
        return [out], clipped
    mode = b.get("splitMode","lines")
    paragraphs = [line.strip() for line in out.splitlines() if line.strip()]
    if mode == "lines":
        return paragraphs[:available], clipped or len(paragraphs) > available
    limit, slots = b.get("partChars",40), min(available,b.get("maxParts",4))
    parts = []
    for index, paragraph in enumerate(paragraphs):
        if mode == "sentence" and parts and re.search(r"[,，、：:]$", parts[-1]):
            paragraph = parts.pop() + paragraph
        while paragraph:
            if len(parts) >= slots:
                return parts, True
            # A complete URL may exceed a bubble's limit. Avoid cutting a URL at a
            # punctuation mark that happens to be a sentence boundary in ordinary text.
            urls = list(re.finditer(url_pattern, paragraph))
            ends = [m.end() for m in re.finditer(r"[。！？!?]+[”’」』）)\]】》~～♪]*|\.(?=\s|$)", paragraph)
                    if not any(u.start() < m.end() < u.end() for u in urls)]
            remaining_slots = max(1, slots-len(parts)-(len(paragraphs)-index-1))
            min_chars = max(0, min(limit,len(paragraph)-(remaining_slots-1)*limit))
            fitting = [e for e in ends if min_chars <= e <= limit]
            if mode == "sentence" and ends:
                end = ends[0]
            elif fitting:
                end = fitting[0]
            elif mode == "sentence" or len(paragraph) <= limit:
                end = len(paragraph)
            else:
                boundaries = [m.end() for m in re.finditer(r"[，、,；;：:\s]", paragraph[:limit]) if m.end() >= min_chars]
                end = boundaries[-1] if boundaries else limit
                for url in urls:
                    if url.start() < end < url.end():
                        end = url.start() or url.end()
                        break
            part = paragraph[:end].strip()
            if part:
                parts.append(part)
            paragraph = paragraph[end:].strip()
    return parts, clipped


async def wait_until(deadline, valid):
    while valid():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return True
        await asyncio.sleep(min(.25, remaining))
    return False


class Planner:
    def __init__(self, db):
        self.db = db
        self.reset()

    def reset(self):
        self.dialogues, self.interjections, self.handovers = {}, {}, {}
        self.latest_direct = {}
        self.enabled_at = time.time()
        self.next_tick = None

    def takeover(self, kind, target):
        scope = kind, target
        self.handovers[scope] = self.handovers.get(scope,0) + 1
        self.dialogues = {k:t for k,t in self.dialogues.items() if k[:2] != scope}

    def marker(self, account, kind, target, speaker=""):
        sql = "SELECT ifnull(max(rowid),0) FROM messages WHERE account=? AND kind=? AND target=? AND direction='incoming'"
        params = (account,kind,target)
        if speaker:
            sql += " AND sender_id=?"
            params += (speaker,)
        return self.db.execute(sql, params).fetchone()[0]

    def job(self, worker, kind, target, speaker, ident, text, spoken, reason, *, scheduled=False):
        scope = kind,target
        marker = self.marker(worker.account, kind, target, speaker if reason in ("direct","continue") else "")
        if reason=="direct":
            key = (kind,target,speaker)
            self.latest_direct.pop(key,None)
            self.latest_direct[key] = ident
            # Only the 32 queued jobs plus the running job can still need a marker.
            if len(self.latest_direct)>64:
                self.latest_direct.pop(next(iter(self.latest_direct)))
        return Job(worker.revision,worker.account,kind,target,speaker,ident,text,spoken,reason,
                   marker,self.handovers.get(scope,0),scheduled)

    def main_limit_reached(self, account, date, cap):
        confirmed = self.db.execute("SELECT confirmed FROM chat_topic_day WHERE account=? AND day=?",
                                    (account,date)).fetchone()
        return confirmed is not None and confirmed[0] >= cap

    def eligible(self, worker, job, rules):
        if self.handovers.get((job.kind,job.target),0) != job.manual:
            return False
        b = rules.get("behavior") or {}
        if job.reason=="direct" and (rules.get("splitReplies") or b.get("replyDelaySeconds") or b.get("continuousReply")):
            if self.latest_direct.get((job.kind,job.target,job.sender))!=job.ident:
                return False
        elif job.reason != "direct":
            speaker = job.sender if job.reason in ("direct","continue") else ""
            if self.marker(job.account,job.kind,job.target,speaker) != job.marker:
                return False
        if job.reason == "main-contact":
            today = day(time.time())
            if self.main_limit_reached(job.account,today,3 if job.scheduled else main_cap(job.account,today)):
                return False
        return True

    def reply_reason(self, worker, kind, target, sender, parts, mentioned, spoken, direct):
        key = kind,target,sender
        b = worker.config["rules"].get("behavior") or {}
        now = time.time()
        elsewhere = not mentioned and any(isinstance(p,dict) and p.get("type") in ("at","reply") for p in parts)
        if elsewhere:
            self.dialogues.pop(key,None)
            return None
        name = b.get("botName","").strip()
        named = name and worker.config["rules"]["trigger"] == "mention-or-wake-word" and name.casefold() in spoken.casefold()
        if direct or named:
            return "direct"
        if worker.config["rules"]["trigger"] == "manual":
            return None
        if b.get("continuousReply") and now-self.dialogues.get(key,0) < 300:
            return "continue"
        last = self.interjections.get((kind,target),0)
        if (kind != "group" or not b.get("smartGroup") or now-last < b.get("interjectInterval",180)
            or random.randrange(100) >= b.get("interjectChance",10)):
            return None
        count, people = self.db.execute("""SELECT COUNT(*),COUNT(DISTINCT sender_id) FROM messages
            WHERE account=? AND kind='group' AND target=? AND direction='incoming' AND ts>=? AND sender_id<>''""",
                                        (worker.account,target,now-90)).fetchone()
        if count >= 5 and people >= 2:
            self.interjections[kind,target] = now
            return "interject"
        return None

    def remember_dialogue(self, job):
        if job.sender and job.reason in ("direct","continue"):
            now = time.time()
            self.dialogues = {k:t for k,t in self.dialogues.items() if now-t <= 300}
            self.dialogues[job.kind,job.target,job.sender] = now

    def record_attempt(self, account, kind, target, now, close):
        self.db.execute("INSERT OR REPLACE INTO chat_topic_attempt VALUES(?,?,?,?)",(account,kind,target,int(now)))
        if close:
            date = day(now)
            self.db.execute("""INSERT INTO chat_topic_day VALUES(?,?,1,0,?) ON CONFLICT(account,day)
                            DO UPDATE SET attempts=attempts+1,last_attempt=excluded.last_attempt""",(account,date,int(now)))
            self.db.execute("DELETE FROM chat_topic_day WHERE account=? AND day<date(?, '-31 days')",(account,date))

    def configure_main_interval(self, account, rules):
        settings = rules.get("behavior") or {}
        target = settings.get("closeFriendQq")
        minutes = settings.get("closeFriendIntervalMinutes", 0)
        with self.db:
            if (not target or settings.get("closeFriendAccountId") != account or settings.get("closeFriendTimes")
                    or type(minutes) is not int or not 1 <= minutes <= 10080):
                self.db.execute("DELETE FROM chat_main_interval WHERE account=?", (account,))
                return
            self.db.execute("""INSERT INTO chat_main_interval VALUES(?,?,?,?)
                ON CONFLICT(account) DO UPDATE SET target=excluded.target,minutes=excluded.minutes,next_due=excluded.next_due
                WHERE target != excluded.target OR minutes != excluded.minutes""",
                            (account,target,minutes,math.ceil(time.time()) + minutes*60))

    def interval_topic(self, worker, target, minutes, now):
        row = self.db.execute("SELECT next_due FROM chat_main_interval WHERE account=? AND target=? AND minutes=?",
                              (worker.account,target,minutes)).fetchone()
        if not row or now < row[0]:
            return None
        period = minutes * 60
        # Advance past missed occurrences in one step. A restart after the due
        # time waits for the next occurrence, even inside the scheduling window.
        due = row[0] + int((now - row[0]) // period) * period
        send = (due >= self.enabled_at and now - due < 60 and day(due) == day(now) and not quiet_at(worker.config["rules"],due)
                and worker.authorized("private",target) and not self.main_limit_reached(worker.account,day(now),3))
        next_due = (math.ceil(now) if send else due) + period
        with self.db:
            changed = self.db.execute("""UPDATE chat_main_interval SET next_due=?
                WHERE account=? AND target=? AND minutes=? AND next_due=?""", (next_due,worker.account,target,minutes,row[0]))
            if not changed.rowcount or not send:
                return None
            self.record_attempt(worker.account,"private",target,now,True)
        return self.job(worker,"private",target,target,"","","","main-contact",scheduled=True)

    def scheduled_topic(self, worker, target, times, now):
        local = time.localtime(now)
        slot = time.strftime("%H:%M",local)
        if slot not in times or not worker.authorized("private",target):
            return None
        date = time.strftime("%Y-%m-%d",local)
        with self.db:
            if self.main_limit_reached(worker.account,date,3):
                return None
            # Claim before generation or dispatch: a restart or repeated local minute
            # must not retry a QQ delivery whose result may be unknown.
            claimed = self.db.execute("INSERT OR IGNORE INTO chat_scheduled_slot VALUES(?,?,?)",
                                      (worker.account,date,slot))
            if not claimed.rowcount:
                return None
            self.db.execute("DELETE FROM chat_scheduled_slot WHERE account=? AND day<date(?, '-31 days')",
                            (worker.account,date))
            self.record_attempt(worker.account,"private",target,now,True)
        return self.job(worker,"private",target,target,"","","","main-contact",scheduled=True)

    def topic(self, worker, now=None, roll=None):
        if not worker.config or worker.thinking or not worker.queue.empty():
            return None
        now = time.time() if now is None else now
        rules = worker.config["rules"]
        b = rules.get("behavior") or {}
        main = b.get("closeFriendQq","") if b.get("closeFriendAccountId") == worker.account else ""
        if rules["trigger"] == "manual":
            return None
        times = b.get("closeFriendTimes") or []
        minutes = b.get("closeFriendIntervalMinutes", 0)
        if main and times and rules.get("privateReplies"):
            job = self.scheduled_topic(worker,main,times,now)
            if job:
                return job
        if main and not times and type(minutes) is int and 1 <= minutes <= 10080 and rules.get("privateReplies"):
            job = self.interval_topic(worker,main,minutes,now)
            if job:
                return job
        automatic_main = bool(main) and not (times or minutes)
        if not (automatic_main or b.get("proactiveGroups") or b.get("proactiveFriends")):
            return None
        delay = b.get("proactiveMinutes",30)*60
        interval = min(300,delay) if automatic_main else delay
        if now < (self.next_tick if self.next_tick is not None else self.enabled_at+delay):
            return None
        self.next_tick = now + interval
        date = day(now)
        candidates = []
        for kind,target in worker.allowed.intersection(worker.directory):
            close = kind == "private" and target == main
            if close and not automatic_main:
                continue
            if not worker.authorized(kind,target) or not rules.get("privateReplies" if kind == "private" else "groupReplies"):
                continue
            if not close and not b.get("proactiveFriends" if kind == "private" else "proactiveGroups"):
                continue
            last, incoming = self.db.execute("""SELECT max(ts),max(CASE WHEN direction='incoming' THEN ts END)
                FROM messages WHERE account=? AND kind=? AND target=?""",(worker.account,kind,target)).fetchone()
            prev = self.db.execute("SELECT ts FROM chat_topic_attempt WHERE account=? AND kind=? AND target=?",
                                   (worker.account,kind,target)).fetchone()
            if (not incoming and not close) or now-max(last or self.enabled_at,prev[0] if prev else 0) < delay:
                continue
            if close:
                record = self.db.execute("SELECT attempts,confirmed FROM chat_topic_day WHERE account=? AND day=?",
                                         (worker.account,date)).fetchone()
                last_main = self.db.execute("SELECT max(last_attempt) FROM chat_topic_day WHERE account=?",
                                            (worker.account,)).fetchone()[0]
                if (record and (record[0]>=6 or record[1]>=main_cap(worker.account,date))
                    or last_main is not None and now-last_main < 10800
                    or (random.randrange(100) if roll is None else roll) >= 20):
                    continue
            candidates.append((prev[0] if prev else 0,last or 0,kind,target,close))
        if not candidates:
            return None
        _,_,kind,target,close = min(candidates)
        with self.db:
            self.record_attempt(worker.account,kind,target,now,close)
        return self.job(worker,kind,target,target if kind=="private" else "","","","", "main-contact" if close else "idle")
