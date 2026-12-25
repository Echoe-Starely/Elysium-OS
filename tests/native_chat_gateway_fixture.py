"""Drive the real worker behind a temporary Unix socket for the Rust gateway test."""
import asyncio
import json
import sys
from pathlib import Path
from test_native_chat_worker import NativeChat, until
from test_social_runtime import FakeVault
from test_social_service import LoginBrowser
from chat_social_service import PlatformService

async def run():
    fixture = NativeChat()
    await fixture.asyncSetUp()
    try:
        print(json.dumps({"path": fixture.sock, "model": fixture.model_url}), flush=True)
        while True:
            command = (await asyncio.to_thread(sys.stdin.readline)).strip()
            if not command:
                return
            if command == "online":
                fixture.jobs.append(asyncio.create_task(fixture.bot.serve(
                    fixture.worker.sync, fixture.worker.event, fixture.worker.disconnect)))
                await until(lambda: len(fixture.worker.directory) == 2)
                result = True
            elif command == "platform":
                browser = LoginBrowser()
                fixture.worker.social_runtime = PlatformService(
                    fixture.worker, None, Path(fixture.temp.name), FakeVault(), browser)
                result = True
            elif command == "authorize":
                browser.authorized = True
                result = True
            elif command == "incoming":
                fixture.message(42, "group", mentioned=True)
                await until(lambda: fixture.store.usage(str(fixture.account))["sent"] == 2)
                result = {"prompt": fixture.model_calls[-1]["messages"],
                          "calls": [call for call, _ in fixture.qq_sends]}
            elif command == "wake-after-save":
                before = len(fixture.model_calls)
                for ident, sentence in enumerate(("只有一个逗号，", "爱莉，能看到信息吗", "，，"), start=80):
                    fixture.push(dict(post_type="message", self_id=fixture.account, user_id=202202,
                                      group_id=303303, message_type="group", message_id=ident,
                                      message=[{"type":"at","data":{"qq":str(fixture.account)}},
                                               {"type":"text","data":{"text":sentence}}]))
                await until(lambda: len(fixture.qq_sends) >= 5)
                result = [call["messages"] for call in fixture.model_calls[before:]]
            else:
                raise ValueError("unknown fixture operation")
            print(json.dumps(result), flush=True)
    finally:
        if fixture.worker.social_runtime is not None:
            await fixture.worker.social_runtime.close()
        await fixture.asyncTearDown()

if __name__ == "__main__":
    asyncio.run(run())
