"""Exercise automatic participation with a private QQ peer and local model HTTP fixture."""
import asyncio
import json
import os
import time
import unittest
from unittest.mock import patch

import test_native_chat_worker as fixture

behavior = fixture.chat.behavior


class ChatBehavior(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.f = fixture.NativeChat()
        await self.f.asyncSetUp()
        self.addAsyncCleanup(self.f.asyncTearDown)
        await self.f.online()
        self.worker = self.f.worker
        self.db = self.f.store.db

    async def enable(self, **settings):
        self.f.config["rules"]["behavior"] = settings
        await self.f.request("enable", {"config":self.f.config})
        self.worker.planner.enabled_at -= 4000

    def incoming(self, kind, target, text="早前的真实入站", sender="202202", offset=400):
        self.f.store.add("101101", kind, target, text, "incoming", text, "测试发送者",
                         int(time.time())-offset, sender_id=sender)

    async def test_idle_real_history_scope_persona_and_receipt(self):
        self.incoming("group", "303303", "群聊机密")
        await self.enable(proactiveFriends=True, proactiveMinutes=5, topicMessageCount=2)
        self.worker.topic_tick()
        self.assertTrue(self.worker.queue.empty())
        self.incoming("private", "202202")
        self.worker.planner.next_tick = 0
        self.worker.topic_tick()
        await fixture.until(lambda:self.f.store.used_today("101101") == 1)
        self.assertEqual([action for action,_ in self.f.qq_sends], ["send_private_msg"])
        messages = self.f.model_calls[-1]["messages"]
        self.assertEqual(messages[0], fixture.chat.prompt(self.f.config, "example", [])[0])
        self.assertIn("早前的真实入站", str(messages))
        self.assertNotIn("群聊机密", str(messages))
        self.assertEqual(json.loads(messages[-1]["content"])["event"], "idle")
        self.worker.planner.next_tick = 0
        self.worker.topic_tick()
        self.assertTrue(self.worker.queue.empty())

    async def test_optional_silence_and_new_message_cancel_inflight_topic(self):
        self.incoming("group", "303303")
        await self.enable(proactiveGroups=True, proactiveMinutes=5)
        self.f.model_response = (200, {"choices":[{"message":{"content":"[SKIP]"}}]})
        self.worker.topic_tick()
        await fixture.until(lambda:self.f.model_calls and not self.worker.thinking)
        self.assertFalse(self.f.qq_sends)
        self.db.execute("DELETE FROM chat_topic_attempt")
        self.worker.planner.next_tick = 0
        self.f.model_response = None
        self.f.model_gate.clear()
        self.worker.topic_tick()
        await fixture.until(lambda:len(self.f.model_calls) == 2)
        self.f.message(88,"group")
        await fixture.until(lambda:self.f.store.usage("101101")["received"] == 2)
        self.f.model_gate.set()
        await fixture.until(lambda:not self.worker.thinking)
        self.assertFalse(self.f.qq_sends)

    async def test_main_contact_bound_private_only_durable_receipt_and_quota(self):
        await self.enable(closeFriendQq="202202",closeFriendAccountId="000000",proactiveMinutes=5)
        self.worker.topic_tick(roll=0)
        self.assertTrue(self.worker.queue.empty())
        await self.enable(closeFriendQq="202202",closeFriendAccountId="101101",proactiveMinutes=5)
        self.worker.topic_tick(roll=20)
        self.assertTrue(self.worker.queue.empty())
        self.worker.planner.next_tick = 0
        self.worker.topic_tick(roll=0)
        await fixture.until(lambda:self.f.store.used_today("101101") == 1)
        date = behavior.day(time.time())
        reopened = fixture.chat.History(os.path.join(self.f.temp.name,"history.sqlite"))
        try:
            row = reopened.db.execute("SELECT attempts,confirmed FROM chat_topic_day WHERE account=? AND day=?",
                                       ("101101",date)).fetchone()
            self.assertEqual(tuple(row),(1,1))
        finally:
            reopened.db.close()
        self.worker.planner.next_tick = 0
        self.assertIsNone(self.worker.planner.topic(self.worker,time.time()+3600,roll=0))
        self.db.execute("UPDATE chat_topic_day SET confirmed=?,last_attempt=0",
                        (behavior.main_cap("101101",date),))
        self.db.execute("UPDATE chat_topic_attempt SET ts=0")
        self.db.execute("UPDATE messages SET ts=0")
        self.worker.planner.next_tick = 0
        self.assertIsNone(self.worker.planner.topic(self.worker,roll=0))
        self.assertEqual(self.f.store.usage("101101")["today"]["automatic"],1)

    async def test_automatic_main_gap_survives_midnight_and_worker_restart(self):
        await self.enable(closeFriendQq="202202",closeFriendAccountId="101101",proactiveMinutes=5)
        last = int(time.mktime((2026,11,26,23,50,0,0,0,-1)))
        prior = self.worker.planner
        prior.enabled_at = last - 3600
        self.assertEqual(prior.topic(self.worker,last,roll=0).reason, "main-contact")
        planner = behavior.Planner(self.db)
        planner.enabled_at = last + 60
        self.incoming("private", "202202", offset=time.time() - last)
        self.assertIsNone(planner.topic(self.worker,last + 10799,roll=0))
        planner.next_tick = 0
        self.assertEqual(planner.topic(self.worker,last + 10800,roll=0).reason, "main-contact")

    async def test_interval_is_persisted_on_save_and_never_catches_up_after_restart(self):
        start = int(time.mktime((2026,11,26,23,50,37,0,0,-1)))
        settings = dict(closeFriendQq="202202",closeFriendAccountId="101101",closeFriendIntervalMinutes=30)
        with patch.object(time,"time",return_value=start + .25):
            await self.enable(**settings)
        due = start + 1 + 1800
        def next_due():
            return self.db.execute("SELECT next_due FROM chat_main_interval WHERE account='101101'").fetchone()[0]
        self.assertEqual(next_due(),due)
        planner = self.worker.planner
        self.assertIsNone(planner.topic(self.worker,due-1))
        self.assertTrue(planner.topic(self.worker,due).scheduled)
        self.assertIsNone(planner.topic(self.worker,due))
        with self.db:
            behavior.confirmed_main(self.db,"101101","202202",due+12)
        self.assertEqual(next_due(),due+1812)
        restart = next_due() + 3*1800 + 2
        with patch.object(time,"time",return_value=restart):
            reloaded = behavior.Planner(self.db)
            reloaded.configure_main_interval("101101",self.f.config["rules"])
        self.assertIsNone(reloaded.topic(self.worker,restart))
        self.assertEqual(next_due(),restart-2+1800)
        self.assertIsNone(reloaded.topic(self.worker,next_due()-1))
        self.assertTrue(reloaded.topic(self.worker,next_due()).scheduled)
        # Reapplying new rules takes effect without a QQ reconnect. Changing the
        # interval starts a fresh full interval; a daily schedule retires it.
        updated = restart + 2000
        with patch.object(time,"time",return_value=updated):
            paused = await self.f.request("pause", {"forSettings":True})
            self.f.config["rules"]["behavior"]["closeFriendIntervalMinutes"] = 10
            live = await self.f.request("apply-settings", {"resumeToken":paused["resumeToken"],"config":self.f.config})
            self.assertTrue(live["enabled"])
            self.assertEqual(next_due(),updated+600)
            await self.enable(closeFriendQq="202202",closeFriendAccountId="101101",closeFriendTimes=["08:00"])
            self.assertIsNone(self.db.execute("SELECT 1 FROM chat_main_interval").fetchone())

    async def test_interval_honors_quiet_at_due_and_day_limit(self):
        start = int(time.mktime((2026,11,26,23,58,55,0,0,-1)))
        self.f.config["rules"].update(quietHours=True,quietStart="22:00",quietEnd="00:00")
        with patch.object(time,"time",return_value=start):
            await self.enable(closeFriendQq="202202",closeFriendAccountId="101101",closeFriendIntervalMinutes=1)
        planner = self.worker.planner
        # The tick is after midnight, but the occurrence itself fell in quiet hours.
        self.assertIsNone(planner.topic(self.worker,start+70))
        due = start + 120
        with self.db:
            for _ in range(3):
                behavior.confirmed_main(self.db,"101101","another",due-1)
        self.assertIsNone(planner.topic(self.worker,due))
        self.assertEqual(self.db.execute("SELECT sum(attempts) FROM chat_topic_day").fetchone()[0],0)

    async def test_interval_produces_exactly_one_qq_receipt_and_keeps_reply_quota(self):
        self.f.config["rules"]["dailyLimit"] = 1
        await self.enable(closeFriendQq="202202",closeFriendAccountId="101101",closeFriendIntervalMinutes=1)
        due = self.db.execute("SELECT next_due FROM chat_main_interval").fetchone()[0]
        self.worker.topic_tick(due-1)
        self.assertTrue(self.worker.queue.empty())
        self.worker.topic_tick(due)
        await fixture.until(lambda:len(self.f.qq_sends)==1 and not self.worker.thinking)
        self.assertEqual(self.f.qq_sends[0][0],"send_private_msg")
        self.assertEqual(self.f.qq_sends[0][1]["user_id"],"202202")
        self.assertEqual(json.loads(self.f.model_calls[0]["messages"][-1]["content"])["operation"],"send_scheduled_greeting")
        self.worker.topic_tick(due)
        self.assertTrue(self.worker.queue.empty())
        self.assertEqual(self.f.store.used_today("101101"),1)
        self.worker.topic_tick(due+120)
        self.assertTrue(self.worker.queue.empty())

    async def test_manual_main_times_override_idle_and_roll_and_survive_restart(self):
        today = time.localtime()[:3]
        first = time.mktime((*today, 8, 0, 0, 0, 0, -1))
        await self.enable(closeFriendQq="202202", closeFriendAccountId="101101",
                          closeFriendTimes=["08:00","08:01","08:02"], proactiveFriends=True)
        self.assertIsNone(self.worker.planner.topic(self.worker, first-1, roll=0))
        with patch.object(behavior, "main_cap", return_value=2):
            for index in range(3):
                self.worker.topic_tick(now=first+60*index, roll=99)
                await fixture.until(lambda:len(self.f.qq_sends) == index+1 and not self.worker.thinking)
                self.assertEqual(self.f.qq_sends[-1][0], "send_private_msg")
                self.assertEqual(self.f.qq_sends[-1][1]["user_id"], "202202")
                event = json.loads(self.f.model_calls[-1]["messages"][-1]["content"])
                self.assertEqual((event["operation"], event["optional"]), ("send_scheduled_greeting",False))
                reopened = fixture.chat.History(os.path.join(self.f.temp.name,"history.sqlite"))
                try:
                    restored = behavior.Planner(reopened.db)
                    self.assertIsNone(restored.topic(self.worker,first+60*index+59,roll=0))
                finally:
                    reopened.db.close()
                if index == 0:
                    self.incoming("private", "202202", offset=0)
        # Even when ordinary idle-friend topics are enabled, this friend only uses its slots.
        self.worker.planner.next_tick = 0
        self.assertIsNone(self.worker.planner.topic(self.worker,first+36*3600,roll=0))
        tomorrow = time.mktime((*today[:2],today[2]+1,8,0,0,0,0,-1))
        self.assertTrue(self.worker.planner.topic(self.worker,tomorrow).scheduled)

    async def test_manual_main_times_respect_permissions_quiet_hours_and_daily_limit(self):
        now = time.time()
        chosen = dict(closeFriendQq="202202",closeFriendAccountId="101101",
                      closeFriendTimes=[time.strftime("%H:%M",time.localtime(now))])
        await self.enable(**dict(chosen, closeFriendAccountId="999999"))
        self.assertIsNone(self.worker.planner.topic(self.worker,now))
        self.f.config["rules"].update(privateReplies=False)
        await self.enable(**chosen)
        self.assertIsNone(self.worker.planner.topic(self.worker,now))
        self.f.config["rules"].update(privateReplies=True,quietHours=True,quietStart="00:00",quietEnd="00:00")
        await self.enable(**chosen)
        self.worker.topic_tick(now)
        self.assertTrue(self.worker.queue.empty())
        self.f.config["rules"].update(quietHours=False,dailyLimit=1)
        self.f.store.add("101101","private","202202","previous","outgoing","已发送","测试",int(now),automatic=True)
        await self.enable(**chosen)
        self.worker.topic_tick(now)
        self.assertTrue(self.worker.queue.empty())
        self.worker.pause()
        self.worker.topic_tick(now)
        self.assertTrue(self.worker.queue.empty())
        self.assertEqual(self.db.execute("SELECT count(*) FROM chat_scheduled_slot").fetchone()[0],0)

    async def test_same_speaker_continuation_and_addressed_elsewhere(self):
        self.f.config["rules"]["memory"] = False
        await self.enable(continuousReply=True)
        self.f.message(1,"group",mentioned=True)
        await fixture.until(lambda:self.f.store.used_today("101101") == 1)
        self.f.message(2,"group",sender=404404)
        self.f.message(3,"group")
        await fixture.until(lambda:self.f.store.used_today("101101") == 2)
        msgs = self.f.model_calls[-1]["messages"]
        self.assertIn('"event": "continue"', msgs[-1]["content"])
        self.assertIn("收到的消息 1", str(msgs[:-1]))
        self.assertNotIn("收到的消息 2", str(msgs))
        self.f.push(dict(post_type="message",self_id=self.f.account,user_id=202202,group_id=303303,
                         message_type="group",message_id=4,message=[{"type":"at","data":{"qq":"404404"}}]))
        self.f.message(5,"group")
        await fixture.until(lambda:self.f.store.usage("101101")["received"] == 5)
        self.assertEqual(len(self.f.model_calls),2)

    async def test_group_interject_distinct_speakers_recent_context_and_throttle(self):
        self.f.config["rules"]["memory"] = False
        await self.enable(smartGroup=True,interjectChance=25,interjectInterval=60)
        with patch.object(behavior.random,"randrange",return_value=0):
            for ident in range(1,5):
                self.f.message(ident,"group")
            await fixture.until(lambda:self.f.store.usage("101101")["received"] == 4)
            self.assertFalse(self.f.model_calls)
            self.f.message(5,"group",sender=404404)
            await fixture.until(lambda:self.f.store.used_today("101101") == 1)
            self.f.message(6,"group")
            await fixture.until(lambda:self.f.store.usage("101101")["received"] == 6)
        self.assertEqual(len(self.f.model_calls),1)
        msgs = self.f.model_calls[0]["messages"]
        self.assertIn('"event": "interject"', msgs[-1]["content"])
        self.assertIn("收到的消息 1", str(msgs))

    async def test_split_cancels_unsent_parts_on_manual_takeover(self):
        self.f.config["rules"]["splitReplies"] = True
        await self.enable(splitMode="strict",partChars=10,maxParts=8,partIntervalMs=300)
        self.f.model_response = (200,{"choices":[{"message":{"content":"第一句。第二句。第三句。"}}]})
        self.f.message(12,"group",mentioned=True)
        await fixture.until(lambda:self.f.store.used_today("101101") == 1)
        await self.f.request("send",dict(accountId="101101",kind="group",targetId="303303",text="人工接手"))
        await fixture.until(lambda:not self.worker.thinking)
        self.assertEqual([p["message"][0]["data"]["text"] for _,p in self.f.qq_sends], ["第一句。","人工接手"])

    async def test_unmatched_group_followup_preserves_the_only_wake_reply(self):
        self.f.config["rules"].update(splitReplies=True,trigger="wake-word",wakeWords="唤醒",memory=False)
        await self.enable()
        def send(ident, text):
            self.f.push(dict(post_type="message",self_id=self.f.account,user_id=202202,group_id=303303,
                             message_type="group",message_id=ident,message=[{"type":"text","data":{"text":text}}]))
        self.f.model_gate.clear()
        send(21,"唤醒，能看到吗？")
        await fixture.until(lambda:len(self.f.model_calls)==1)
        send(22,"这是一个补充")
        await fixture.until(lambda:self.f.store.usage("101101")["received"]==2)
        self.f.model_gate.set()
        await fixture.until(lambda:len(self.f.qq_sends)==1 and not self.worker.thinking)
        self.assertEqual(len(self.f.model_calls),1)

        self.f.model_gate.clear()
        send(23,"唤醒，旧问题")
        await fixture.until(lambda:len(self.f.model_calls)==2)
        send(24,"唤醒，新问题")
        await fixture.until(lambda:len(self.f.model_calls)==3)
        self.f.model_gate.set()
        await fixture.until(lambda:len(self.f.qq_sends)==2 and not self.worker.thinking)
        self.assertEqual(self.f.model_calls[-1]["messages"][-1]["content"],"唤醒，新问题")

    async def test_personal_memory_has_attribution_and_private_group_boundary(self):
        await self.enable()
        planner = self.worker.planner
        private = planner.job(self.worker,"private","202202","202202","1","私聊记录","", "direct")
        group = planner.job(self.worker,"group","303303","202202","2","群聊记录","", "direct")
        behavior.saved_turn(self.db,private,"私聊答复")
        behavior.saved_turn(self.db,group,"群聊答复")
        self.assertEqual(behavior.memories(self.db,group,self.worker.authorized),[])
        self.assertIn("群聊答复",str(behavior.memories(self.db,private,self.worker.authorized)))
        self.assertFalse(behavior.memories(self.db,private,lambda *_: False))
        self.assertFalse(behavior.memories(self.db,private._replace(sender="404404"),self.worker.authorized))

    def test_split_boundaries_and_reasoning(self):
        rules = {"splitReplies":True,"behavior":{"splitMode":"strict","partChars":10,"maxParts":8}}
        url = "https://example.com/this-is/a-long-link"
        parts, clipped = behavior.reply_parts("看看 "+url+" 分享。",rules,8)
        self.assertIn(url,parts)
        self.assertFalse(clipped)
        self.assertEqual(behavior.reply_parts("```\ntext\n```",rules,8),(["```\ntext\n```"],False))
        self.assertEqual(behavior.reply_parts("甲。乙。丙。",rules,2),(["甲。","乙。丙。"],False))
        self.assertEqual(behavior.reply_parts("甲"*35,rules,2),(["甲"*10,"甲"*10],True))
        for mode,enabled in [("quick",False),("deep",True),("auto",True)]:
            body = {"messages":[{"role":"user","content":"你好"}]}
            behavior.apply_reasoning(body,mode)
            self.assertEqual(body["thinking"]["type"],"enabled" if enabled else "disabled")
        self.assertEqual(body["reasoning_effort"],"low")
