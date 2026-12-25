"""Exercise the production Unix JSON transport and sidecar peer checks under Linux identities."""
import asyncio
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

FILES = Path(__file__).resolve().parents[1] / "platform/openwrt/package/elysiumd/files"
sys.path.insert(0, str(FILES))
from chat_social_bridge import BridgeError, UnixJsonRpcTransport


async def server(directory):
    import chat_browser_sidecar as sidecar
    # Substitute only the persistent browser account provider for this protocol/identity fixture.
    class Provider:
        def __init__(self, ports):
            assert ports["x"] > 0 and ports["bilibili"] > 0
            self.login_until = 0
        def request(self, method, params):
            if method != "login":
                raise sidecar.BrowserError("login_required")
            return {"phase":"authorization_pending"}
        def close(self): pass
    sidecar.SocialBrowser = Provider
    sidecar.BINARY = str(directory / "fixture-public-reader")
    sidecar.CONTROL, sidecar.SOCIAL = str(directory / "control.sock"), str(directory / "social.sock")
    try:
        await sidecar.supervise()
    except asyncio.CancelledError:
        pass


def client(path, allowed):
    transport = UnixJsonRpcTransport(path, 3, expected_uid=10003)
    if allowed:
        assert transport.request("login", {})["result"] == {"phase":"authorization_pending"}
        assert transport.request("snapshot", {})["error"] == {"code":"login_required"}
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as public:
            public.settimeout(5)
            public.connect(str(Path(path).with_name("control.sock")))
            public.sendall(b"R")
            assert public.recv(16) == b"public"
        try:
            UnixJsonRpcTransport(path, 3, expected_uid=10004).request("login", {})
        except BridgeError:
            return
        raise AssertionError("client accepted wrong server UID")
    try:
        transport.request("login", {})
    except BridgeError:
        return
    raise AssertionError("server accepted a foreign client UID")


def child(uid, *args):
    return ["setpriv", "--reuid="+str(uid), "--regid=10001", "--clear-groups", sys.executable, "-B", __file__, *args]


def main():
    assert os.geteuid() == 0 and {name for _, name in socket.if_nameindex()} == {"lo"}
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        os.chown(directory, 10003, 10001)
        os.chmod(directory, 0o750)
        reader = directory / "fixture-public-reader"
        reader.write_text("#!/bin/sh\nprintf public >&3\n")
        reader.chmod(0o555)
        proc = subprocess.Popen(child(10003, "server", temp))
        try:
            endpoint = directory / "social.sock"
            deadline = time.monotonic() + 5
            while not endpoint.exists():
                assert proc.poll() is None and time.monotonic() < deadline
                time.sleep(.05)
            info = endpoint.stat()
            assert (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (10003, 10001, 0o660)
            subprocess.run(child(10001, "client", str(endpoint), "allow"), check=True, timeout=10)
            # Group access allows connect, so failure here exercises SO_PEERCRED on the server.
            subprocess.run(child(10002, "client", str(endpoint), "deny"), check=True, timeout=10)
        finally:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=8)
        assert not endpoint.exists()
    print("PASS: native sidecar socket ownership, caller UID, peer UID, typed errors and shutdown")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        main()
    elif sys.argv[1] == "server":
        asyncio.run(server(Path(sys.argv[2])))
    elif sys.argv[1] == "client":
        client(sys.argv[2], sys.argv[3] == "allow")
