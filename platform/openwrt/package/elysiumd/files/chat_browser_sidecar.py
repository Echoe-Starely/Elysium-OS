"""Supervise a single Firefox browser lease inside an unprivileged, offline namespace."""
import asyncio
import contextlib
import json
import re
import os
import signal
import socket
import stat
import struct
import sys
import tempfile
import time
from pathlib import Path

# Python -I omits the script directory. Load modules from this read-only jail mount.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import chat_browser_network as net
from chat_social_browser import BrowserError, SocialBrowser

SOCIAL = "/run/elysium-browser/social.sock"
CONTROL = "/run/elysium-browser/control.sock"
EGRESS = "/run/elysium-browser-net/egress.sock"
BINARY = "/usr/lib/elysium-browser/worker"


async def relay(reader,writer,scope):
    remote = None
    try:
        upstream, remote = await asyncio.wait_for(asyncio.open_unix_connection(EGRESS),3)
        remote.write(scope)
        await remote.drain()
        await net.exchange(reader,writer,upstream,remote)
    except (OSError,asyncio.TimeoutError):
        pass
    finally:
        if remote:
            remote.close()
        writer.close()


async def social_request(reader, writer, backend, lock):
    request_id = None
    try:
        if net.peer_uid(writer) != 10001:
            return
        line = await asyncio.wait_for(reader.readline(), 4)
        if len(line) > 256 * 1024 or not line.endswith(b"\n"):
            return
        msg = json.loads(line)
        if not isinstance(msg, dict):
            return
        request_id = msg.get("id")
        if not isinstance(request_id, str) or not re.fullmatch(r"[0-9a-f]{32}", request_id):
            return
        if lock.locked():
            raise BrowserError("browser_busy")
        async with lock:
            result = await asyncio.to_thread(backend.request, msg.get("method"), msg.get("params"))
        reply = {"id": request_id, "ok": True, "result": result}
        encoded = json.dumps(reply, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) + 1 > 6 * 1024 * 1024:
            raise BrowserError("browser_response_too_large")
    except (OSError, ValueError, TypeError, RecursionError, BrowserError) as exc:
        # Never disclose page text, input, session grants or Marionette error messages.
        code = str(exc) if isinstance(exc, BrowserError) and re.fullmatch(r"[a-z_]{1,64}", str(exc)) else "browser_request"
        encoded = json.dumps({"id": request_id, "ok": False, "error": {"code": code}}).encode("ascii")
    finally:
        try:
            if "encoded" in locals():
                writer.write(encoded + b"\n")
                await asyncio.wait_for(writer.drain(), 4)
        finally:
            writer.close()


def discard_socket(path):
    if os.path.lexists(path):
        previous = os.lstat(path)
        if not stat.S_ISSOCK(previous.st_mode) or previous.st_uid != os.geteuid():
            raise RuntimeError("Unexpected browser socket identity")
        os.unlink(path)


async def run_public_worker(peer, port):
    with tempfile.TemporaryDirectory(prefix="chat-browser-") as temp:
        env = {"LANG":"C.UTF-8","PATH":"/usr/bin:/bin","HOME":temp,"TMPDIR":temp,
               "HTTPS_PROXY":"socks5h://127.0.0.1:%d"%port}
        args = [BINARY,"--browser-worker"]
        pid = os.posix_spawn(args[0],args,env,setsid=True,
                             file_actions=[(os.POSIX_SPAWN_DUP2,peer.fileno(),3)])
        # The browser protocol owns this socket until EOF or shutdown.
        peer.close()
        try:
            until = time.monotonic()+1850
            while time.monotonic()<until:
                if os.waitpid(pid,os.WNOHANG)[0]:
                    pid = 0
                    break
                await asyncio.sleep(.1)
        finally:
            if pid:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(pid,signal.SIGKILL)
                with contextlib.suppress(ChildProcessError):
                    os.waitpid(pid,0)


async def supervise():
    if os.geteuid() != 10003:
        raise RuntimeError("Browser requires its dedicated OS identity")
    os.umask(0o077)
    discard_socket(CONTROL)
    discard_socket(SOCIAL)
    backend = None
    listener = socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    try:
        listener.bind(CONTROL)
        os.chmod(CONTROL,0o660)
        listener.listen(4)
        listener.setblocking(False)
        loop = asyncio.get_running_loop()
        task = asyncio.current_task()
        loop.add_signal_handler(signal.SIGTERM,task.cancel)
        public = await asyncio.start_server(lambda r,w:relay(r,w,b"P"),"127.0.0.1",0)
        x_proxy = await asyncio.start_server(lambda r,w:relay(r,w,b"X"),"127.0.0.1",0)
        bili_proxy = await asyncio.start_server(lambda r,w:relay(r,w,b"B"),"127.0.0.1",0)
        ports = {"x": x_proxy.sockets[0].getsockname()[1], "bilibili": bili_proxy.sockets[0].getsockname()[1]}
        backend = SocialBrowser(ports)
        lock = asyncio.Lock()
        social = await asyncio.start_unix_server(lambda r,w: social_request(r,w,backend,lock), SOCIAL, limit=256*1024)
        os.chmod(SOCIAL, 0o660)
        async with public, x_proxy, bili_proxy, social:
            while True:
                peer,_ = await loop.sock_accept(listener)
                with peer:
                    uid = struct.unpack("3i",peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]
                    if uid != 10001:
                        continue
                    try:
                        kind=await asyncio.wait_for(loop.sock_recv(peer,1),3)
                    except asyncio.TimeoutError:
                        continue
                    if kind != b"R":
                        continue
                    async with lock:
                        if backend.login_until > time.monotonic():
                            # The inherited worker also shares this one-browser memory allowance.
                            # Keep the current human authorization form intact until it is released.
                            continue
                        await asyncio.to_thread(backend.close)
                        await run_public_worker(peer, public.sockets[0].getsockname()[1])
    finally:
        listener.close()
        if backend:
            # A submitted Firefox call owns the driver until its worker thread returns.
            async with lock:
                await asyncio.to_thread(backend.close)
        discard_socket(SOCIAL)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(CONTROL)


if __name__ == "__main__":
    with contextlib.suppress(asyncio.CancelledError):
        asyncio.run(supervise())
