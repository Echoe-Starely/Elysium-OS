"""Native account library, model selection, and QQ acknowledgement integration."""
import asyncio
import base64
import json
import unittest
from unittest import mock
from datetime import datetime

import test_native_chat_worker as fixture


GIF = "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"


class MediaLibrary(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.f = fixture.NativeChat()
        await self.f.asyncSetUp()
        self.addAsyncCleanup(self.f.asyncTearDown)
        await self.f.online()

    async def upload(self, kind="sticker", name="测试素材"):
        response = await self.f.request("library-add", dict(
            accountId=str(self.f.account), kind=kind, name=name, description="测试图说明",
            dataUrl="data:image/gif;base64," + GIF))
        return response["mediaLibrary"][-1]["id"]

    def selection(self, ids, reply="回复文字"):
        args = json.dumps(dict(media=ids, reply=reply), ensure_ascii=False)
        self.f.model_response = (200, {"choices":[{"message":{"tool_calls":[
            {"id":"fixture-out","type":"function","function":{"name":"send_chat_media","arguments":args}}]}}],
            "usage":{"total_tokens":27}})

    async def test_automatic_selection_single_model_call_qq_receipt_and_manual_reference(self):
        sticker = await self.upload()
        portrait = await self.upload(kind="reference", name="自选参考图")
        self.selection([sticker, "face:14"])
        self.f.config["rules"]["sendImages"] = True
        await self.f.request("enable", {"config":self.f.config})
        self.f.push(dict(post_type="message", self_id=self.f.account, user_id=202202, message_type="private",
                         message_id=345, message=[{"type":"text","data":{"text":"请给我发表情包"}}]))
        await fixture.until(lambda: self.f.qq_sends and not self.f.worker.thinking)
        self.assertEqual(len(self.f.model_calls),1)
        request = self.f.model_calls[0]
        self.assertEqual(request["tool_choice"], {"type":"function","function":{"name":"send_chat_media"}})
        system = request["messages"][0]["content"]
        self.assertEqual(system, "\n\n".join([*self.f.config["persona"].values(),self.f.config["rules"]["instructions"]]))
        catalog = [t["function"] for t in request["tools"] if t["function"]["name"]=="send_chat_media"][0]
        self.assertIn(sticker, catalog["parameters"]["properties"]["media"]["items"]["enum"])
        self.assertIn(portrait, catalog["description"])
        self.assertNotIn(GIF,json.dumps(request))
        self.assertEqual(self.f.qq_sends, [("send_private_msg", {"user_id":"202202","message":[
            {"type":"text","data":{"text":"回复文字"}}, {"type":"image","data":{"file":"base64://"+GIF,"sub_type":1}},
            {"type":"face","data":{"id":"14"}}]})])
        state = await self.f.request("state")
        self.assertEqual((state["usage"]["sent"],state["usage"]["tokens"]),(1,27))
        self.assertEqual(self.f.store.used_today("101101"),1)
        context = dict(accountId="101101",kind="group",targetId="303303")
        await self.f.request("send",dict(context,text="",attachment={"type":"library","id":portrait}))
        self.assertEqual(self.f.qq_sends[1],("send_group_msg",{"group_id":"303303","message":[
            {"type":"image","data":{"file":"base64://"+GIF,"sub_type":0}}]}))

    async def test_private_encrypted_storage_reopen_tamper_and_removal(self):
        ident = await self.upload()
        raw = base64.b64decode(GIF)
        db = self.f.store.db
        metadata, content = db.execute("SELECT metadata,content FROM library_assets").fetchone()
        self.assertNotIn("测试素材".encode(),metadata)
        self.assertNotIn(raw,content)
        store = self.f.store.library
        store.cipher = None
        self.assertEqual(store.content("101101",ident)[1],raw)
        self.assertEqual(store.list("202202"),[])
        with self.assertRaises(fixture.chat.library.LibraryError):
            store.remove("202202",ident)
        db.execute("UPDATE library_assets SET content=?", (content[:-1]+bytes([content[-1]^1]),))
        with self.assertRaisesRegex(fixture.chat.library.LibraryError,"完整性"):
            store.content("101101",ident)
        await self.f.request("library-remove",dict(accountId="202202",id=ident),409)
        state = await self.f.request("library-remove",dict(accountId="101101",id=ident))
        self.assertEqual(state["mediaLibrary"],[])

    async def test_visual_reference_bound_to_account_and_text_only_retry_without_duplicate_qq_send(self):
        await self.upload("reference","面板角色参考")
        await self.upload("sticker","普通表情")
        self.f.store.library.add("44444","其他账号的参考","","reference","image/gif",base64.b64decode(GIF))
        self.f.config["rules"].update(vision=True,sendImages=False,memory=False)
        await self.f.request("enable",{"config":self.f.config})
        requests = []
        async def provider(url, key, data, timeout):
            requests.append(data)
            if len(requests)==1:
                raise fixture.chat.UpstreamStatus(400,fixture.chat.error_codes({"error":{
                    "type":"invalid_request_error","message":"image_url is not supported by this model"}}))
            return {"choices":[{"message":{"content":"文字回执"}}],"usage":{"total_tokens":11}}
        with mock.patch.object(fixture.chat,"post",side_effect=provider):
            self.f.message(41,"group",mentioned=True)
            await fixture.until(lambda:self.f.qq_sends and not self.f.worker.thinking)
        self.assertEqual(len(requests),2)
        original, retry = (row["messages"] for row in requests)
        self.assertEqual(original[0],fixture.chat.prompt(self.f.config,"",[])[0])
        references = original[2]["content"]
        self.assertEqual(len(references),2)
        self.assertEqual(json.loads(references[0]["text"])["name"],"面板角色参考")
        self.assertTrue(references[1]["image_url"]["url"].endswith(GIF))
        self.assertEqual(json.loads(retry[1]["content"])["source"], "Elysium OS 系统时钟")
        self.assertEqual([retry[0], *retry[2:]], [original[0],original[-1]])
        self.assertEqual(self.f.store.usage(str(self.f.account))["tokens"],11)
        self.assertEqual(len(self.f.qq_sends),1)
        image = {"role":"user","content":[{"type":"text","text":"［图片］"},
                                          {"type":"image_url","image_url":{"url":"data:image/png;base64,AA=="}}]}
        self.assertIsNone(fixture.chat.text_only_request({},{"messages":[image]}))
        self.assertEqual(fixture.chat.text_only_request({"_visualCaption":"我的问题"},{"messages":[image]})["messages"],
                         [{"role":"user","content":"我的问题"}])

    async def test_account_quota_and_stale_generation(self):
        ident = await self.upload()
        store = self.f.store.library
        for i in range(39):
            store.add("101101",str(i),"","image","image/gif",base64.b64decode(GIF))
        with self.assertRaisesRegex(fixture.chat.library.LibraryError,"40"):
            store.add("101101","超额","","image","image/gif",base64.b64decode(GIF))
        store.add("202202","独立额度","","image","image/gif",base64.b64decode(GIF))
        self.f.config["rules"]["sendImages"] = True
        self.selection([ident],"")
        await self.f.request("enable",{"config":self.f.config})
        self.f.model_gate.clear()
        self.f.message(346,"private")
        await fixture.until(lambda: self.f.model_calls)
        await self.f.request("library-remove",dict(accountId="101101",id=ident))
        self.f.model_gate.set()
        await fixture.until(lambda: not self.f.worker.thinking)
        self.assertEqual(self.f.qq_sends,[])

    async def test_disabled_and_invalid_tool_requests(self):
        ident = await self.upload()
        def extras():
            return self.f.worker.turn_tools(self.f.config,"101101","private","202202", lambda: True)
        self.assertFalse(extras().definitions)
        self.f.config["rules"]["sendImages"] = True
        tool = extras()
        for ids in ([ident,ident],["/etc/hosts"],["https://example.invalid/image"],["face:99999"],[ident]*3):
            with self.assertRaises(fixture.chat.web.WebError):
                await tool.invoke("send_chat_media", dict(media=ids,reply=""))
        self.assertEqual(self.f.qq_sends,[])

    async def test_spontaneous_pure_sticker_and_unconfirmed_receipt(self):
        ident = await self.upload()
        self.f.config["rules"].update(sendImages=True, memory=False)
        self.selection([ident], "")
        await self.f.request("enable", {"config":self.f.config})
        self.f.message(347,"private")
        await fixture.until(lambda: self.f.qq_sends and not self.f.worker.thinking)
        self.assertEqual(self.f.model_calls[0]["tool_choice"],"auto")
        self.assertEqual(self.f.qq_sends[0][1]["message"],[
            {"type":"image","data":{"file":"base64://"+GIF,"sub_type":1}}])
        self.f.drop_receipt = True
        self.f.message(348,"private")
        await fixture.until(lambda: len(self.f.qq_sends) == 2 and not self.f.worker.thinking)
        self.assertEqual(self.f.store.used_today("101101"),1)
        self.assertEqual(self.f.store.db.execute("SELECT sent FROM usage WHERE account='101101'").fetchone()[0],1)

    async def test_clock_and_legacy_tool_envelope(self):
        tool = self.f.worker.turn_tools(self.f.config,"101101","private","202202",lambda:True)
        tool.prepare([{"role":"user","content":"现在几点？"}], tools_enabled=True)
        self.assertIsNone(tool.requested_tool)
        self.assertIn("get_current_time", [item["function"]["name"] for item in tool.definitions])
        observed = await tool.invoke("get_current_time",{})
        self.assertEqual(tool.format_clock("{{date}}"),datetime.now().date().isoformat())
        self.assertRegex(observed["time_seconds"],r"^\d\d:\d\d:\d\d$")
        comparison = "北京 18:30，纽约 05:30。"
        self.assertEqual(tool.format_clock(comparison), comparison)
        mixed = self.f.worker.turn_tools(self.f.config,"101101","private","202202",lambda:True)
        mixed.prepare([{"role":"user","content":"我明天在东京开会要几点起床？"}], tools_enabled=True)
        self.assertEqual(mixed.format_clock("07:30 出门吧。"), "07:30 出门吧。")
        mixed.prepare([{"role":"user","content":"巴黎现在几点，如果已经下班就明早再聊。"}], tools_enabled=False)
        refusal = "我不知道巴黎现在的准确时间。"
        self.assertEqual(mixed.format_clock(refusal), refusal)
        spec = "<｜DSML｜calls><｜DSML｜invoke name=\"send_chat_media\"><｜DSML｜parameter name=\"media\" string=\"false\">[\"face:14\"]</｜DSML｜parameter><｜DSML｜parameter name=\"reply\" string=\"true\">hi</｜DSML｜parameter></｜DSML｜invoke></｜DSML｜calls>"
        calls = fixture.chat.web.fallback_calls(spec,1)
        self.assertEqual(json.loads(calls[0]["function"]["arguments"]),dict(media=["face:14"],reply="hi"))
        for invalid in (spec[:30], "`"+spec, spec+"<X/>", spec.replace("<｜DSML｜calls>","<!DOCTYPE plant><｜DSML｜calls>")):
            with self.assertRaises(fixture.chat.web.WebError):
                fixture.chat.web.fallback_calls(invalid,0)
