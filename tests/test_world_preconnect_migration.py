"""Run r1230 and the candidate helper/core against a loopback WD/Webshare fixture in Linux."""
import argparse
from contextlib import contextmanager
from hashlib import sha224, sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import ssl
import subprocess
import tempfile
from threading import Thread
import time


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=30).stdout


def dump(path, data):
    path.write_text(json.dumps(data))


def read(sock, count):
    data = b""
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            raise EOFError
        data += part
    return data


def address(sock):
    kind = read(sock, 1)
    if kind == b"\x03":
        host = read(sock, read(sock, 1)[0]).decode()
    elif kind == b"\x01":
        host = socket.inet_ntop(socket.AF_INET, read(sock, 4))
    else:
        host = socket.inet_ntop(socket.AF_INET6, read(sock, 16))
    return host, int.from_bytes(read(sock, 2), "big")


def start(server):
    Thread(target=server.serve_forever, daemon=True).start()
    return server


class Front(ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, marker, tls):
        super().__init__(("127.0.0.1", 0), FrontRequest)
        self.marker = marker
        self.tls = tls

    def node(self, name):
        return {"name": name, "type": "trojan", "server": "127.0.0.1",
                "port": self.server_address[1], "password": "fixture-" + self.marker,
                "sni": "test.invalid", "skip-cert-verify": True}


class FrontRequest(BaseRequestHandler):
    def handle(self):
        try:
            with self.server.tls.wrap_socket(self.request, server_side=True) as conn:
                conn.settimeout(8)
                auth = sha224(("fixture-" + self.server.marker).encode()).hexdigest().encode()
                assert read(conn, 59) == auth + b"\r\n\x01"
                target = address(conn)
                assert read(conn, 2) == b"\r\n"
                if target == ("landing.invalid", 1080):
                    assert read(conn, 1) == b"\x05"
                    methods = read(conn, read(conn, 1)[0])
                    assert 2 in methods
                    conn.sendall(b"\x05\x02")
                    assert read(conn, 1) == b"\x01"
                    assert read(conn, read(conn, 1)[0]) == b"landing-user"
                    assert read(conn, read(conn, 1)[0]) == b"landing-password"
                    conn.sendall(b"\x01\x00")
                    assert read(conn, 3) == b"\x05\x01\x00"
                    target = address(conn)
                    conn.sendall(b"\x05\x00\x00\x01" + bytes(6))
                    hop = "webshare"
                else:
                    hop = "single"
                assert target == ("page.invalid", 80)
                assert read(conn, 4) == b"GET "
                conn.sendall((self.server.marker + ":" + hop + "\n").encode())
        except (EOFError, TimeoutError, ConnectionError, ssl.SSLError):
            pass  # An unused standby may be closed on process exit.


class Provider(BaseHTTPRequestHandler):
    def do_GET(self):
        assert self.path == "/wd"
        self.server.requests += 1
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(self.server.nodes).encode())

    def log_message(self, *args):
        pass


def request(port):
    with socket.create_connection(("127.0.0.1", port), timeout=4) as conn:
        conn.sendall(b"\x05\x01\x00")
        assert read(conn, 2) == b"\x05\x00"
        conn.sendall(b"\x05\x01\x00\x03\x0cpage.invalid\x00\x50")
        assert read(conn, 3) == b"\x05\x00\x00"
        address(conn)
        conn.sendall(b"GET / HTTP/1.0\r\n\r\n")
        return conn.makefile("rb").readline().decode().strip()


def main(args, root):
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("run in an isolated network namespace")
    run("ip", "link", "set", "lo", "up")
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=test.invalid", "-keyout", root/"key", "-out", root/"cert")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root/"cert", root/"key")
    old = start(Front("old", tls))
    new = start(Front("new", tls))
    server = start(ThreadingHTTPServer(("127.0.0.1", 0), Provider))
    server.nodes = {"proxies": [new.node("Japan 07"), new.node("Japan 02")]}
    server.requests = 0
    profile = root/"profiles"/"WD"
    profile.mkdir(parents=True)
    seed = profile/"nodes.yaml"
    dump(seed, {"proxies": [old.node("Japan 07"), old.node("Japan 02")]})
    upstream = f"http://127.0.0.1:{server.server_port}/wd"
    source = {"external-controller-unix": "/unused", "mode":"rule",
              "proxies":[{"name":"Webshare","type":"socks5","server":"landing.invalid","port":1080,
                          "username":"landing-user","password":"landing-password","dialer-proxy":"WD"}],
              "proxy-providers":{"wd":{"type":"http","url":upstream,"path":"nodes.yaml"}},
              "proxy-groups":[{"name":"WD","type":"select","use":["wd"]},
                              {"name":"Out","type":"select","proxies":["Webshare","WD"]}],
              "rules":["MATCH,Out"]}
    off, on = (profile/"native-runtime.json", profile/"native-runtime.next.json")
    dump(off, {**source, "elysium-socks5-preconnect":False})
    dump(on, {**source, "elysium-socks5-preconnect":True})
    control = root/"world.sock"
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        port = s.getsockname()[1]
    count = 0
    receipt = []

    def publish(config):
        dump(profile.parents[1]/"state.json", {"active":"WD","profiles":[{"id":"WD","configFile":str(config)}]})

    @contextmanager
    def boot(version, config):
        nonlocal count
        count += 1
        helper, core = version/"elysium-world-native", version/"world-core"
        work = root/f"prepare-{count}"
        work.mkdir()
        run(helper,"prepare-candidate",profile,config,work)
        run(core,"check",work/"boot.json")
        run(helper,"commit-seeds",profile,work)
        run(helper,"prepare",profile,config,work)
        cfg = json.loads((work/"boot.json").read_text())
        dump(work/"boot.json", {**cfg,"listen":f"127.0.0.1:{port}","control_socket":str(control)})
        proc = subprocess.Popen([core,work/"boot.json"],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        def ctl(*words):
            return json.loads(run(core,"ctl",control,*words))
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError(proc.stderr.read().decode())
                try:
                    ctl("status")
                    break
                except subprocess.CalledProcessError:
                    time.sleep(.025)
            publish(config)
            yield ctl, cfg
        finally:
            proc.terminate()
            proc.wait(timeout=4)
            proc.stderr.close()

    def verify(ctl, enabled, expected, stage):
        status = ctl("status")
        assert status["mode"] == "rule"
        assert status["selections"]["WD"] == "Japan 02"
        assert status["selections"]["Out"] == "Webshare"
        assert status["diagnostics"]["preconnect"]["enabled"] == enabled
        chained = request(port)
        ctl("select","Out","WD")
        single = request(port)
        ctl("select","Out","Webshare")
        assert (chained,single) == (expected+":webshare",expected+":single")
        receipt.append({"stage":stage, "preconnect":enabled,"rule":True,"selected":"Japan 02",
                        "single":single,"double":chained,"providerRequests":server.requests})

    # Create two genuine r1230 states. The disabled slot intentionally retains old endpoint+credential.
    with boot(args.parent, off) as (ctl, _):
        ctl("select","WD","Japan 02")
        verify(ctl,False,"old","r1230_first_off")
    with boot(args.parent, on) as (ctl, cfg):
        ctl("refresh")
        assert server.requests == 1
        verify(ctl,True,"new","r1230_on_refreshed")
        active_file = cfg["policy_state_file"]
    with boot(args.parent, off) as (ctl, _):
        verify(ctl,False,"old","r1230_off_regression")
    with boot(args.parent, on) as (ctl, _):
        verify(ctl,True,"new","r1230_published_at_upgrade")
    seed.unlink()
    server.shutdown()
    server.server_close()
    for cfg, enabled, stage in [(off,False,"candidate_off"),(on,True,"candidate_on"),
                                (off,False,"candidate_off_again"),(off,False,"candidate_off_reboot")]:
        with boot(args.candidate,cfg) as (ctl, boot_cfg):
            assert boot_cfg["policy_state_file"] == active_file
            assert boot_cfg["initial_provider_paths"] == {}
            verify(ctl,enabled,"new",stage)
    assert server.requests == 1
    # These additional legacy profiles were refreshed off-line through the daemon's
    # inactive refresh entry point. Neither has an activation configFile or seed.
    inactive = start(ThreadingHTTPServer(("127.0.0.1", 0), Provider))
    inactive.nodes = {"proxies": [new.node("Japan 02")]}
    inactive.requests = 0
    inactive_examples = []
    for name, was_on in [("same", True), ("first_toggle", False)]:
        profile = root/name/"profiles"/"WD"
        profile.mkdir(parents=True)
        inactive_source = {**source, "proxy-providers":{"wd":{
            "type":"http","url":f"http://127.0.0.1:{inactive.server_port}/wd","path":"no-seed.yaml"}}}
        old_config = profile/"check.incoming"
        candidate_config = profile/"native-runtime.json"
        dump(old_config, {**inactive_source, "elysium-socks5-preconnect":was_on})
        dump(candidate_config, {**inactive_source, "elysium-socks5-preconnect":True})
        dump(profile.parents[1]/"state.json", {"active":None,"profiles":[{"id":"WD","configFile":None}]})
        work = root/(name+"-refresh")
        work.mkdir()
        run(args.parent/"elysium-world-native","prepare",profile,old_config,work)
        boot_file = work/"boot.json"
        old_settings = json.loads(boot_file.read_text())
        assert json.loads(run(args.parent/"world-core","refresh-providers-offline",boot_file))["changed"]
        inactive_examples.append((name,profile,candidate_config,old_settings["policy_state_file"]))
    assert inactive.requests == 2
    inactive.shutdown()
    inactive.server_close()
    for name, profile, config, state_file in inactive_examples:
        with boot(args.candidate,config) as (ctl, boot_cfg):
            assert boot_cfg["policy_state_file"] == state_file
            assert boot_cfg["initial_provider_paths"] == {}
            verify(ctl,True,"new","r1230_inactive_"+name)
            receipt[-1]["providerRequests"] = inactive.requests
    for front in [old,new]:
        front.shutdown()
        front.server_close()
    return {"test":"isolated native executable migration","allPassed":True,"provider":"loopback fixture",
            "parent":{p:sha256((args.parent/p).read_bytes()).hexdigest() for p in ["world-core","elysium-world-native"]},
            "candidate":{p:sha256((args.candidate/p).read_bytes()).hexdigest() for p in ["world-core","elysium-world-native"]},
            "activeProfileRefreshRequests":server.requests,"inactiveProfileRefreshRequests":inactive.requests,
            "providerRequestsDuringCandidateSavesAndBoots":0,"stages":receipt}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent",type=Path,required=True)
    parser.add_argument("--candidate",type=Path,required=True)
    params = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="world-standby-") as temp:
        print(json.dumps(main(params,Path(temp)),indent=2))
