"""Emit one actual worker status using in-memory model, browser and QQ fixtures."""
import asyncio
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tests"))
from test_social_service import PlatformServiceTests


async def status():
    fixture = PlatformServiceTests()
    await fixture.asyncSetUp()
    try:
        await fixture.start_service()
        await fixture.command("login")
        await fixture.command("loginInput", input={"type": "click", "frameId": "a" * 32, "x": 20, "y": 20})
        await fixture.command("login")
        await fixture.subscribe()
        await fixture.worker.social_runtime.tick()
        await fixture.command("feedback", itemId="42", decision="accepted", reason="offline")
        return await fixture.command("status")
    finally:
        await fixture.asyncTearDown()
        fixture.doCleanups()


if __name__ == "__main__":
    print(json.dumps(asyncio.run(status()), ensure_ascii=True))
