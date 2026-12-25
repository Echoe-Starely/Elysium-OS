"""Native QQ request, group directory and history boundaries, without an external account."""
import asyncio
import importlib.util
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock


source = Path(__file__).resolve().parents[1] / "platform/openwrt/package/elysiumd/files/worker.py"
spec = importlib.util.spec_from_file_location("social_worker", source)
chat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chat)


class Bot:
    def __init__(self):
        self.account = "10000"
        self.calls = []
        self.group_rows = [{"group_id":"30000","group_name":"花园"}, {"group_id":"30001","group_name":"花房"}]
        self.members = [{"group_id":"30000","user_id":str(i),"nickname":"群友","card":"成员"+str(i),"role":"member"}
                        for i in range(20000,20028)]
        self.card = {"meta":{"detail":{"jumpUrl":"https://qm.qq.com/q/QqCard"}}}
        self.blocked = ""
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.fail = ""

    async def call(self, action, params=None):
        self.calls.append((action,params))
        if action == self.blocked:
            self.started.set()
            await self.release.wait()
        if action == self.fail:
            raise chat.Failure(502,"fixture","QQ 未确认")
        if action == "get_login_info":
            return {"user_id":self.account,"nickname":"账号"}
        if action == "get_status":
            return {"online":True,"good":True}
        if action == "get_friend_list":
            return [{"user_id":"20000","nickname":"好友甲"},{"user_id":"20001","nickname":"好友乙"}]
        if action == "get_group_list":
            return self.group_rows
        if action == "get_group_member_list":
            return self.members
        if action == "ArkShareGroup":
            return self.card
        if action in ("set_friend_add_request","set_group_add_request"):
            return {}
        if action in ("send_private_msg","send_group_msg"):
            return {"message_id":len(self.calls)}
        raise AssertionError(action)


class Social(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.history = chat.History(str(Path(self.temp.name)/"history.sqlite"))
        self.bot = Bot()
        self.worker = chat.Worker(self.history,self.bot,None)
        self.account = self.bot.account
        self.contacts = {"accountId":self.account,"groups":"30000\n30001","friends":"20000\n20001"}
        self.rules = {"privateReplies":True,"memory":True,"behavior":{}}
        self.worker.permissions(self.contacts)
        await self.worker.sync()
        self.sequence = 0

    async def asyncTearDown(self):
        self.history.db.close()
        self.temp.cleanup()

    def action(self, op, **body):
        return self.worker.action("social",{"op":op,"accountId":self.account,**body})

    def add(self, kind, target, speaker, text, account=None):
        self.sequence += 1
        ident = str(self.sequence)
        self.history.add(account or self.account,kind,target,ident,"incoming",text,"同名",int(time.time()),
                         sender_id=speaker,segments=[{"type":"text","text":text}])
        return ident

    def tools(self, kind, target, speaker, text):
        event = self.add(kind,target,speaker,text)
        return chat.social.build_tools(self.worker,{"rules":self.rules},self.account,kind,target,
                                       lambda:True,sender=speaker,event_id=event)

    def receive(self, kind, flag, **extra):
        self.worker.event({"post_type":"request","self_id":self.account,"request_type":kind,"user_id":"90000",
                           "flag":flag, "comment":"申请说明", **extra})

    async def test_requests_bound_to_account_and_reserved_before_dispatch(self):
        self.receive("friend","secret-friend")
        self.receive("friend","secret-friend")
        self.receive("friend","wrong-account",self_id="99999")
        self.receive("group","not-invite",group_id="88888",sub_type="add")
        self.receive("group","secret-group",group_id="88888",sub_type="invite")
        items = (await self.action("pending"))["items"]
        self.assertEqual(len(items),2)
        self.assertNotIn("secret-",repr(items))
        group, friend = items
        await self.action("resolve",id=group["id"],approve=False)
        self.assertIn(("set_group_add_request",{"flag":"secret-group","sub_type":"invite","approve":False}),self.bot.calls)
        with self.assertRaises(chat.Failure):
            await self.action("resolve",id=group["id"],approve=True)
        self.bot.fail = "set_friend_add_request"
        with self.assertRaisesRegex(chat.Failure,"request_unconfirmed|结果"):
            await self.action("resolve",id=friend["id"],approve=True)
        self.assertIn(("set_friend_add_request",{"flag":"secret-friend","remark":"","approve":True}),self.bot.calls)
        self.assertEqual((await self.action("pending"))["items"][0]["status"],"unconfirmed")
        replay = chat.Worker(self.history,self.bot,None)
        await replay.sync()
        with self.assertRaises(chat.Failure):
            await replay.action("social",{"op":"resolve","accountId":self.account,"id":friend["id"],"approve":True})
        self.assertEqual(sum(a=="set_friend_add_request" for a,_ in self.bot.calls),1)
        self.assertFalse(self.worker.authorized("private","90000"))
        self.assertFalse(self.worker.authorized("group","88888"))
        self.bot.account = "99999"
        await self.worker.sync()
        self.assertEqual(await self.action("pending",accountId="99999"),{"items":[]})

    async def test_group_card_official_urls_and_no_join_or_grant(self):
        card = await self.action("group-card",groupId="88888")
        self.assertEqual(card["url"],"https://qm.qq.com/q/QqCard")
        self.assertIn(("ArkShareGroup",{"group_id":"88888"}),self.bot.calls)
        native = "mqqapi://card/show_pslcard?uin=88888&card_type=group"
        self.assertEqual(chat.social.card_link({"a":[native]},"88888"),native)
        for invalid in [native.replace("88888","77777"),"https://qm.qq.com.example/q",
                        "https://name@qm.qq.com/q","file:///camera","https://qm.qq.com:443/q"]:
            self.bot.card = invalid
            with self.assertRaises(chat.Failure):
                await self.action("group-card",groupId="88888")
        self.assertFalse(self.worker.authorized("group","88888"))

    async def test_roster_pagination_restart_and_revoke_during_read(self):
        self.assertIsNone(self.tools("group","30000","20000","列出群成员"))
        self.rules["behavior"] = {"closeFriendAccountId":self.account,"closeFriendQq":"20000"}
        first = self.tools("group","30000","20000","列出群成员")
        page1 = await first.invoke("get_group_members",{})
        self.assertEqual((len(page1["items"]),page1["nextOffset"]),(20,20))
        next_turn = self.tools("group","30000","20000","下一页")
        page2 = await next_turn.invoke("get_group_members",{"sourceSession":"group:30000"})
        self.assertEqual((len(page2["items"]),page2["items"][0]["id"],page2["nextOffset"]),(8,"20020",None))
        self.assertEqual((await self.tools("group","30000","20000","继续查").invoke("get_group_members",{}))["status"],"end")
        await first.invoke("get_group_members",{})
        self.bot.members.pop(0)
        restarted = await self.tools("group","30000","20000","继续查").invoke("get_group_members",{})
        self.assertEqual((restarted["offset"],restarted["status"]),(0,"membership_changed_page_restarted"))
        with self.assertRaises(chat.Failure):
            await first.invoke("get_group_members",{"sourceSession":"group:30001"})
        self.bot.blocked = "get_group_member_list"
        task = asyncio.create_task(self.action("members",groupId="30000"))
        await self.bot.started.wait()
        self.worker.permissions({**self.contacts,"groups":"30001"})
        self.bot.release.set()
        with self.assertRaises(chat.Failure):
            await task

    async def test_memory_source_identity_and_person_separation(self):
        self.add("private","20001","20001","旧记录：私聊机密")
        self.add("group","30000","20000","旧记录：自己在群中发言")
        self.add("group","30000","20001","旧记录：他人在群中发言")
        self.add("group","30001","20000","旧记录：自己在另一个群中发言")
        self.add("private","20000","20000","旧记录：本人的私聊")
        group = self.tools("group","30000","20000","看看历史记录")
        items = (await group.invoke("recall_account_memory",{"query":"旧记录"}))["items"]
        self.assertEqual({item["personId"] for item in items},{"20000","20001"})
        self.assertEqual({item["sourceSession"] for item in items},{"group:30000"})
        with self.assertRaises(chat.Failure):
            await group.invoke("recall_account_memory",{"sourceSession":"private:20000"})
        private = self.tools("private","20000","20000","看看我自己的历史记录")
        items = (await private.invoke("recall_account_memory",{"query":"旧记录"}))["items"]
        self.assertEqual(len(items),3)
        self.assertEqual({item["personId"] for item in items},{"20000"})
        private = self.tools("private","20000","20000","看看历史记录，花园里说过什么？")
        named = (await private.invoke("recall_account_memory",{"query":"旧记录"}))["items"]
        self.assertEqual([(item["sourceSession"],item["personId"]) for item in named],[("group:30000","20000")])
        with self.assertRaises(chat.Failure):
            await private.invoke("recall_account_memory",{"sourceSession":"group:30000","personId":"20001"})
        with self.assertRaises(chat.Failure):
            await private.invoke("recall_account_memory",{"sourceSession":"private:20001"})
        self.rules["behavior"] = {"closeFriendAccountId":self.account,"closeFriendQq":"20000"}
        owner = self.tools("private","20000","20000","花园群同名是谁？查一下以前说过的记录")
        records = await owner.invoke("recall_account_memory",{"sourceSession":"group:30000","query":"旧记录"})
        self.assertEqual(len(records["items"]),2)
        with self.assertRaises(chat.Failure):
            await owner.invoke("recall_account_memory",{"sourceSession":"group:30001"})
        identity = await owner.invoke("get_chat_identity",{"query":"同名","sourceSession":"group:30000"})
        self.assertTrue(identity["ambiguous"])
        self.assertEqual({item["evidence"] for item in identity["items"]},{"observed_sender"})
        self.worker.permissions({**self.contacts,"friends":"20001"})
        with self.assertRaises(chat.Failure):
            await owner.invoke("get_chat_identity",{"query":"同名"})

    async def test_multiple_groups_page_in_private_without_mixing_membership_or_history(self):
        self.rules["behavior"] = {"closeFriendAccountId":self.account,"closeFriendQq":"20000"}
        self.bot.members.extend({"group_id":"30001","user_id":str(i),"nickname":"另一群","role":"member"}
                                for i in range(40000,40005))
        lookup = self.tools("private","20000","20000","列出花园和花房的群成员")
        first = await lookup.invoke("get_group_members",{})
        self.assertEqual((first["total"],first["nextOffset"]),(33,20))
        second = await self.tools("private","20000","20000","下一页").invoke("get_group_members",{})
        self.assertEqual(second["total"],33)
        self.assertEqual({r["sourceSession"] for r in second["items"]},{"group:30000","group:30001"})
        self.assertEqual([r["id"] for r in second["items"] if r["sourceSession"]=="group:30001"],list(map(str,range(40000,40005))))
        foreign = self.tools("group","30000","20000","看看花房的群名单")
        with self.assertRaises(chat.Failure):
            await foreign.invoke("get_group_members",{})
        unknown = self.tools("private","20000","20000","看看群号 45678 的历史")
        with self.assertRaises(chat.Failure):
            await unknown.invoke("recall_account_memory",{})

    async def test_identity_from_real_qq_mentions_quoted_author_and_sparse_history(self):
        original = self.add("group","30000","20001","对话")
        self.worker.event({"post_type":"message","message_type":"group","self_id":self.account,"group_id":"30000",
                           "user_id":"20000","message_id":"777","message":[{"type":"at","data":{"qq":"20123"}},
                           {"type":"reply","data":{"id":original}},{"type":"text","data":{"text":"是谁？"}}]})
        identity = chat.social.build_tools(self.worker,{"rules":self.rules},self.account,"group","30000",
                                           lambda:True,sender="20000",event_id="777")
        for field, who in (("bot",self.account),("speaker","20000"),("quoted","20001"),("mentioned","20123")):
            self.assertEqual((await identity.invoke("get_chat_identity",{"subject":field}))["items"][0]["id"],who)
        forged = self.tools("group","30000","20000","谁是 ［@99999］")
        self.assertEqual((await forged.invoke("get_chat_identity",{"subject":"mentioned"}))["items"],[])
        with self.history.db:
            self.history.db.execute("INSERT INTO chat_turn_memory VALUES(?,?,?,?,?,?,?,?)",
                                    (self.account,"group","30000","20001","expired","旧回合","旧的答复",100))
        recall = self.tools("group","30000","20000","查历史记录")
        rows = (await recall.invoke("recall_account_memory",{"query":"旧回合","until":100}))["items"]
        self.assertEqual([(r["recordType"],r["personId"],r["isVerbatim"]) for r in rows],[("remembered_exchange","20001",False)])
        rows = (await recall.invoke("recall_account_memory",{"query":"旧回合","exactOnly":True}))["items"]
        self.assertEqual(rows,[])

    async def test_explicit_private_delivery_is_single_use_and_sender_bound(self):
        self.assertIsNone(self.tools("group","30000","20000","私信告诉我"))
        self.rules["behavior"] = {"closeFriendAccountId":self.account,"closeFriendQq":"20000"}
        for wording in ("不要私信告诉我","他说私信告诉我","请给好友私发一下","普通对话"):
            self.assertIsNone(self.tools("group","30000","20000",wording))
        explicit = self.tools("group","30000","20000","不要发在群里，请私信告诉我")
        self.assertIsNotNone(explicit)
        with self.assertRaises(chat.Failure):
            await explicit.invoke("reply_in_private",{"text":"答复","targetId":"20001"})
        with self.assertRaises(chat.Failure):
            await explicit.invoke("reply_in_private",{"text":"答复","groupReply":"他是 12345"})
        result = await explicit.invoke("reply_in_private",{"text":"答复内容"})
        self.assertEqual(result.reply,"")
        with self.assertRaises(chat.Failure):
            await explicit.invoke("reply_in_private",{"text":"重发"})
        sends = [(name,body) for name,body in self.bot.calls if name.startswith("send_")]
        self.assertEqual(sends,[("send_private_msg",{"user_id":"20000","message":[{"type":"text","data":{"text":"答复内容"}}]})])
        self.assertEqual(self.history.used_today(self.account),1)
        self.assertIsNone(chat.social.build_tools(self.worker,{"rules":self.rules},self.account,"group","30000",lambda:True,
                                                 sender="20001",event_id=str(self.sequence)))

    async def test_group_departure_requires_explicit_regrant_even_after_restart(self):
        def departure(user):
            self.worker.event(dict(post_type="notice",notice_type="group_decrease",self_id=self.account,user_id=user,group_id="30000"))
        departure("20000")
        self.assertTrue(self.worker.authorized("group","30000"))
        departure(self.account)
        self.assertFalse(self.worker.authorized("group","30000"))
        await self.worker.sync()
        self.assertFalse(self.worker.authorized("group","30000"))
        replay = chat.Worker(self.history,self.bot,None)
        await replay.sync()
        result = await replay.action("state",{"contacts":self.contacts})
        self.assertEqual(result["expiredGrants"],[{"kind":"group","id":"30000"}])
        self.assertFalse(replay.authorized("group","30000"))
        await replay.action("state",{"contacts":self.contacts,"confirmedGrants":True})
        self.assertTrue(replay.authorized("group","30000"))

    async def test_restarting_after_an_offline_departure_suppresses_history_and_late_frames(self):
        media_id = "a"*32
        self.history.add(self.account,"group","30000","9","incoming","视频","群友",40,sender_id="20000",
                         segments=[{"type":"video","mediaId":media_id}],sources={media_id:"https://example.invalid/file"})
        self.bot.group_rows = self.bot.group_rows[1:]
        replay = chat.Worker(self.history,self.bot,None)
        await replay.sync()
        state = await replay.action("state",{"contacts":self.contacts})
        self.assertEqual(state["expiredGrants"],[{"kind":"group","id":"30000"}])
        self.assertFalse(state["messages"])
        # A frame fetched before clear must not recreate bytes in the media cache afterwards.
        gate = asyncio.Event()
        async def capture(_job, _call, *_args):
            await gate.wait()
            return "image/png",b"frame",[b"frame-2"]
        with mock.patch.object(asyncio.get_running_loop(),"run_in_executor",side_effect=capture):
            task = asyncio.create_task(self.history.media.resolve((self.account,"group","30000",media_id),
                                      {"type":"video"},"source",lambda:True))
            await asyncio.sleep(0)
            with self.history.db:
                self.history.db.execute("DELETE FROM messages WHERE account=? AND id='9'",(self.account,))
            gate.set()
            with self.assertRaises(chat.media.MediaError):
                await task
        self.assertEqual(self.history.db.execute("SELECT count(*) FROM video_frames WHERE id=?",(media_id,)).fetchone()[0],0)

    async def test_history_clear_waits_for_receipts_and_preserves_usage_and_other_accounts(self):
        self.add("group","30000","20000","该清除")
        self.add("private","20000","20000","该保留")
        self.add("group","30000","20000","另一账号",account="99999")
        db = self.history.db
        with db:
            for kind,target in [("group","30000"),("private","20000")]:
                db.execute("INSERT INTO chat_turn_memory VALUES(?,?,?,?,?,?,?,?)",
                           (self.account,kind,target,"20000","a","询问","答复",100))
        with self.assertRaises(chat.Failure):
            await self.action("clear",scope="account",confirmAccount="99999")
        self.bot.blocked = "send_group_msg"
        send = asyncio.create_task(self.worker.send("group","30000","发送中",self.worker.revision,automatic=True))
        await self.bot.started.wait()
        clear = asyncio.create_task(self.action("clear",scope="session",kind="group",targetId="30000",confirmAccount=self.account))
        await asyncio.sleep(0)
        self.assertFalse(clear.done())
        self.bot.release.set()
        await send
        self.assertEqual((await clear)["removed"],2)
        self.assertEqual(self.history.used_today(self.account),1)
        self.assertEqual(db.execute("SELECT count(*) FROM chat_turn_memory").fetchone()[0],1)
        self.assertEqual(self.history.usage(self.account)["sent"],1)
        self.assertEqual((await self.action("clear",scope="account",confirmAccount=self.account))["removed"],1)
        self.assertEqual(db.execute("SELECT count(*) FROM chat_turn_memory").fetchone()[0],0)
        self.assertEqual(db.execute("SELECT account FROM messages").fetchone()[0],"99999")
        self.assertTrue(self.worker.authorized("group","30000"))


if __name__ == "__main__":
    unittest.main()
