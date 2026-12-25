"""Exercise the candidate core's inactive-profile refresh using local HTTP fixtures."""
import json
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import quote


def active_check(core, path, cfg, requests):
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("use an isolated Linux network namespace for the active test")
    active = path.parent / "active"
    active.mkdir()
    cfg = dict(cfg, **{"external-controller-unix": str(active / "control"), "mixed-port": 0})
    config = active / "active.json"
    config.write_text(json.dumps(cfg))
    child = subprocess.Popen([core, "-d", active, "-f", config],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    class Controller(HTTPConnection):
        def connect(self):
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(5)
            self.sock.connect(str(active / "control"))

    def call(method, endpoint):
        api = Controller("localhost")
        try:
            api.request(method, endpoint)
            response = api.getresponse()
            response.read()
            return response.status
        finally:
            api.close()

    try:
        for _ in range(250):
            if child.poll() is not None:
                raise RuntimeError("active fixture core exited")
            if (active / "control").exists() and (active / "nodes").is_file():
                break
            time.sleep(0.02)
        assert call("GET", "/version") == 200
        for name, status in [("empty-front", 503), ("absent-front", 503), ("blocked", 503),
                             ("literal-direct", 204), ("Tokyo / 1", 204)]:
            assert call("PUT", "/providers/proxies/" + quote(name, safe="")) == status
        assert {p for p, _ in requests} == {"/nodes", "/direct"}
        assert call("GET", "/version") == 200 and child.poll() is None
    finally:
        child.terminate()
        child.wait(timeout=5)


def main(core, test_active):
    requests = []
    payload = b""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append((self.path, self.headers.get("X-Subscription")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server, tempfile.TemporaryDirectory() as tmp:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        dir_ = Path(tmp)
        socket_path = dir_ / "live-controller"
        socket_path.write_bytes(b"live")
        base = f"http://127.0.0.1:{server.server_port}"
        config = {
            "external-controller-unix": str(socket_path),
            "mixed-port": server.server_port,
            "proxy-providers": {
                "Tokyo / 1": {"type": "http", "url": base + "/nodes", "path": "./nodes",
                              "header": {"X-Subscription": ["fixture"]}},
                "blocked": {"type": "http", "url": base + "/must-not-be-direct", "proxy": "REJECT"},
                "empty-front": {"type": "http", "url": base + "/empty-is-private", "proxy": "empty"},
                "absent-front": {"type": "http", "url": base + "/missing-is-private", "proxy": "absent"},
                "literal-direct": {"type": "http", "url": base + "/direct", "proxy": "DIRECT"},
                "static": {"type": "inline", "payload": [{"name": "fixed", "type": "direct"}]},
            },
            "proxy-groups": [{"name": "Group", "type": "select", "use": ["Tokyo / 1"]},
                             {"name": "empty", "type": "select", "use": ["static"], "filter": "^absent$"}],
            "rules": ["MATCH,DIRECT"],
        }
        path = dir_ / "world.json"
        path.write_text(json.dumps(config))
        other = dir_ / "other-profile"
        other.mkdir()
        (other / "nodes").write_bytes(b"original")
        for i, port in enumerate([8080, 8080, 8081, None]):
            if port is None:
                payload = b"proxies: ["
            else:
                payload = json.dumps({"proxies": [
                    {"name": "same name", "type": "http", "server": "127.0.0.1", "port": port}
                ]}).encode()
                expected = payload
            result = subprocess.run([core, "-elysium-refresh-providers", "-d", dir_, "-f", path],
                                    timeout=30, check=True, capture_output=True)
            statuses = json.loads(result.stdout)
            assert statuses == {"Tokyo / 1": port is not None, "blocked": False,
                "empty-front": False, "absent-front": False, "literal-direct": port is not None}, (statuses, requests)
            assert sorted(requests) == sorted([("/nodes", "fixture"), ("/direct", None)] * (i + 1))
            assert socket_path.read_bytes() == b"live"
            assert (dir_ / "nodes").read_bytes() == expected
            assert (other / "nodes").read_bytes() == b"original"
        if test_active:
            payload = expected
            active_check(core, path, config, requests)
        server.shutdown()
    print("PASS: repeated fetch, headers, same-name change, rejected route, invalid update, profile isolation")


if __name__ == "__main__":
    main(sys.argv[1], "--active" in sys.argv[2:])
