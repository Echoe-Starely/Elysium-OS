"""Run inside a loopback-only Linux namespace, as browser UID 10003, with a verified Firefox binary."""
import asyncio
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

FILES = Path(__file__).resolve().parents[1] / "platform/openwrt/package/elysiumd/files"
sys.path.insert(0, str(FILES))
from chat_browser_login import Firefox
import chat_social_browser as social


async def local_page(reader, writer):
    try:
        # Local SOCKS peer. Terminate the fixture request directly, with no DNS or upstream socket.
        assert await reader.readexactly(2) == b"\x05\x01"
        assert await reader.readexactly(1) == b"\x00"
        writer.write(b"\x05\x00")
        await writer.drain()
        assert await reader.readexactly(4) == b"\x05\x01\x00\x03"
        host = await reader.readexactly((await reader.readexactly(1))[0])
        port = int.from_bytes(await reader.readexactly(2), "big")
        if host != b"fixture.test" or port != 80:
            return
        writer.write(b"\x05\x00\x00\x01" + bytes(6))
        await writer.drain()
        request = await reader.readuntil(b"\r\n\r\n")
        target = request.split(b" ", 2)[1]
        mime = b"text/html"
        if target == b"/login":
            page = b"""<!doctype html><button style="position:fixed;left:4px;top:4px;width:120px;height:60px"
              onclick="localStorage.setItem('fixture-auth','yes');location.href='/home'">Authorize fixture</button>"""
        elif target == b"/home":
            page = b"""<!doctype html><body><script>if(localStorage.getItem('fixture-auth')==='yes')document.write(
              '<a data-testid="AppTabBar_Profile_Link" href="/Reader">me</a><i data-testid="SideNav_AccountSwitcher_Button"></i>'+
              '<div role="tablist"><button role="tab" aria-selected="true">Following</button></div>'+
              '<article data-testid="tweet"><a href="/Author/status/123"><time></time></a>'+
              '<p data-testid="tweetText">local following item</p></article><div style="height:1000px"></div>'+
              '<article data-testid="tweet" id="virtual"><a href="/Other/status/122"><time></time></a>'+
              '<p data-testid="tweetText">second item</p></article><div style="height:800px"></div>');
              else document.write('<a data-testid="loginButton" href="/login">local login</a>');
              addEventListener('scroll',()=>{const reused=document.querySelector('#virtual a');
                if(reused)reused.href='/Other/status/121';},{once:true});</script>"""
        elif target == b"/x/web-interface/nav":
            mime = b"application/json"
            page = b'{"code":0,"data":{"isLogin":true,"mid":4321}}'
        elif target == b"/video/BV1ab411c7p8/":
            page = b"""<!doctype html><video width="160" height="90" autoplay muted></video>
              <script>const surface=document.createElement('canvas');surface.width=160;surface.height=90;
              const gc=surface.getContext('2d'),player=document.querySelector('video');
              setInterval(()=>{gc.fillStyle=Date.now()%500<250?'red':'blue';gc.fillRect(0,0,160,90)},80);
              player.srcObject=surface.captureStream(10);player.play().catch(()=>{});
              const track=player.addTextTrack('subtitles','fixture','en');track.mode='hidden';
              track.addCue(new VTTCue(0,5,'local video evidence'));</script>"""
        else:
            page = b"""<!doctype html><input autofocus style="position:fixed;left:10px;top:10px;width:150px;height:40px">
              <article><a href="/video/BV1ab411c7p8/"></a><h3>fixture video</h3></article>"""
        writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: " + mime + b"\r\nContent-Length: " +
                     str(len(page)).encode() + b"\r\n\r\n" + page)
        await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        writer.close()


def drive(executable, port):
    Firefox.executable = executable
    with tempfile.TemporaryDirectory() as profile:
        for run in range(2):
            browser = Firefox(Path(profile), {"http://fixture.test"}, port)
            try:
                browser.start()
                browser.rpc("WebDriver:Navigate", {"url": "http://fixture.test/"})
                frame = browser.frame()
                assert frame["image"].startswith("data:image/png;base64,")
                frame = browser.act({"type":"click", "x":30, "y":30, "frameId":frame["frameId"]})
                browser.act({"type":"text", "text":"fixture", "frameId":frame["frameId"]})
                assert browser.script("return document.querySelector('input').value") == "fixture"
                assert browser.async_script("arguments[arguments.length-1](arguments[0])", "local") == "local"
                if run == 0:
                    browser.script("localStorage.setItem('retained','yes'); return true")
                else:
                    assert browser.script("return localStorage.getItem('retained')") == "yes"
            finally:
                browser.close()
    # Bind synthetic local pages exclusively in this offline fixture process.
    social.ORIGINS["x"] = {"http://fixture.test"}
    social.HOME["x"] = "http://fixture.test/home"
    social.LOGIN["x"] = "http://fixture.test/login"
    social.PAGE = social.PAGE.replace('"https://x.com"', '"http://fixture.test"')
    social.ORIGINS["bilibili"] = {"http://fixture.test"}
    social.HOME["bilibili"] = "http://fixture.test/"
    social.ITEM_URL["bilibili"] = "http://fixture.test/video/{}/"
    social.PAGE = social.PAGE.replace('"https://www.bilibili.com"', '"http://fixture.test"')
    social.ASYNC_PAGE = social.ASYNC_PAGE.replace("https://www.bilibili.com", "http://fixture.test")
    social.ASYNC_PAGE = social.ASYNC_PAGE.replace("https://api.bilibili.com", "http://fixture.test")
    with tempfile.TemporaryDirectory() as accounts:
        def backend():
            return social.SocialBrowser({"x": port, "bilibili": port}, Path(accounts))
        service = backend()
        params = {"platform":"x", "accountId":"fixture"}
        try:
            assert service.request("login", params) == {"phase":"authorization_pending"}
            frame = service.request("loginFrame", params)
            service.request("loginInput", {**params, "input":{"type":"click", "frameId":frame["frameId"], "x":35, "y":30}})
            login = service.request("login", params)
            assert login["phase"] == "authorized" and login["identity"] == "reader"
            params["sessionId"] = login["sessionId"]
            timeline = service.request("snapshot", params)["items"]
            assert timeline[0]["text"] == "local following item"
            assert {row["id"] for row in timeline} == {"123","122","121"}
            service.close()
            service = backend()
            assert service.request("refresh", params)["sessionId"] == login["sessionId"]
            assert service.request("snapshot", params)["items"][0]["id"] == "123"
            service.browser.process.kill()
            service.browser.process.wait(timeout=5)
            assert service.request("snapshot", params)["items"][0]["id"] == "123"
            bili = {"platform":"bilibili","accountId":"fixture"}
            bili["sessionId"] = service.request("login", bili)["sessionId"]
            assert service.request("snapshot", bili)["items"][0]["title"] == "fixture video"
            ident = "BV1ab411c7p8"
            video = service.request("material", {**bili, "itemId":ident})
            assert video["subtitles"][0]["content"] == "local video evidence", video.keys()
            assert video["frames"][0]["dataUrl"].startswith("data:image/jpeg;base64,")
            cropped = service._video_frame(ident)
            assert cropped["dataUrl"].startswith("data:image/jpeg;base64,") and cropped["at"] >= 0
            watched = service.request("action", {**bili, "name":"watch", "payload":{"item":{"itemId":ident}}})
            assert watched["ok"] and watched["at"] > 0
        finally:
            service.close()


async def main(executable):
    assert os.geteuid() == 10003
    assert {name for _, name in socket.if_nameindex()} == {"lo"}, "fixture requires a private network namespace"
    server = await asyncio.start_server(local_page, "127.0.0.1", 0)
    async with server:
        await asyncio.to_thread(drive, executable, server.sockets[0].getsockname()[1])
    print("PASS: native Firefox login, Following, restart/crash recovery, video discovery/playback, subtitles and decoded JPEG")


def stage_missing_libraries(engine, component):
    # This WSL builder has a smaller system library set than the native QQ jail.
    # Supply only missing ELF objects from the matching local OCI runtime, within the fixture.
    linked = subprocess.run(["ldd", str(engine / "libxul.so")], capture_output=True, text=True,
                            env={**os.environ, "LD_LIBRARY_PATH":str(engine)}, check=True)
    missing = set(re.findall(r"^\s*([\w.+-]+) => not found$", linked.stdout, flags=re.M))
    if not missing:
        return
    with tarfile.open(component, "r:") as image:
        def manifest(name):
            return json.load(image.extractfile(name))
        for name in manifest("manifest.json")[0]["Layers"]:
            with tarfile.open(fileobj=image.extractfile(name), mode="r|*") as layer:
                for entry in layer:
                    filename = Path(entry.name).name
                    match = next((soname for soname in missing if filename == soname or filename.startswith(soname + ".")), None)
                    if not match or not entry.isfile() or not 0 < entry.size < 20 * 1024 * 1024:
                        continue
                    with (engine / match).open("xb") as dest:
                        shutil.copyfileobj(layer.extractfile(entry), dest)
                    (engine / match).chmod(0o444)
                    missing.remove(match)
                    if not missing:
                        return
    raise RuntimeError("Native fixture dependencies unavailable: " + ", ".join(sorted(missing)))


if __name__ == "__main__":
    if sys.argv[1] == "--archive":
        from chat_browser_payload import inspect_archive
        assert os.geteuid() == 0 and {name for _, name in socket.if_nameindex()} == {"lo"}
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        manifest = json.loads((FILES / "chat-browser-component.json").read_text())
        with tempfile.TemporaryDirectory() as extracted:
            root = Path(extracted)
            assert inspect_archive(Path(sys.argv[2]), root) == manifest["engineTree"]
            root.chmod(0o755)
            if len(sys.argv) > 3:
                stage_missing_libraries(root, sys.argv[3])
            wrapper = root / "fixture-launch"
            wrapper.write_text("#!/bin/sh\nexport LD_LIBRARY_PATH=" + shlex.quote(str(root)) +
                               "\nexec " + shlex.quote(str(root / "firefox")) + ' "$@"\n')
            wrapper.chmod(0o555)
            version = subprocess.run(["setpriv", "--reuid=10003", "--regid=10001", "--clear-groups",
                                      str(wrapper), "--version"], capture_output=True, text=True)
            if version.returncode:
                raise RuntimeError("Local Firefox prerequisites: " + version.stderr[-2000:])
            subprocess.run(["setpriv", "--reuid=10003", "--regid=10001", "--clear-groups", sys.executable,
                            "-B", __file__, str(wrapper)], check=True, timeout=90)
    else:
        asyncio.run(main(sys.argv[1]))
