"""Browser, DNS, UDP and fixed-exit measurements. Runs exclusively inside the NIC-less test VM."""
import asyncio
import base64
from contextlib import ExitStack
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import time

import lab

SITE = Path("/tmp/site")
LANDING = lab.EXITS[0]
FRONT = lab.FRONTS[0]
ORIGIN = lab.ORIGIN
FRONT_PORT = 9500
ROOT = Path("/tmp")
CHROME_ENV = {**os.environ, "HOME": "/tmp/chrome-home", "LD_LIBRARY_PATH": "/browser/lib",
              "FONTCONFIG_PATH": "/browser/fontconfig"}


def setup_files():
    SITE.mkdir()
    (SITE / "index.html").write_text('<!doctype html><meta charset=utf-8><link rel="stylesheet" href="/screen.css">'
                                   '<main><h1>World fixture ready</h1><img width="96" height="48" src="/hero.svg"></main>')
    (SITE / "screen.css").write_text('body{margin:40px;background:#fff;color:#123;font:24px sans-serif}')
    (SITE / "hero.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg" width="96" height="48"><rect width="96" height="48" fill="#375"/></svg>')
    (SITE / "warm.html").write_text('<!doctype html><p>Alternate service discovery</p>')
    for path in ("/tmp/chrome-home", "/dev/shm", "/root", "/etc/netns/client"):
        Path(path).mkdir(exist_ok=True, parents=True)
    Path("/etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\n")
    Path("/etc/hosts").write_text("127.0.0.1 localhost\n::1 localhost\n")
    Path("/etc/nsswitch.conf").write_text("hosts: files dns\n")
    Path("/etc/resolv.conf").write_text("nameserver 10.73.1.1\n")
    os.symlink("/browser/fontconfig/fonts", "/tmp/fonts")


def ns(where, *command):
    return ["ip", "netns", "exec", where, *map(str, command)]


def spawn(stack, *cmd, label, env=None):
    log = open(f"/tmp/{label}.log", "ab", buffering=0)
    stack.callback(log.close)
    p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=env)
    stack.callback(lab.kill, p)
    return p


def wait(check, seconds, label, process=None):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if process is not None and process.poll() is not None:
            raise RuntimeError(f"{label} exited {process.returncode}")
        if check():
            return
        time.sleep(.05)
    raise RuntimeError("timeout: " + label)


async def http_origin():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/server.pem", "/server.key")
    ctx.set_alpn_protocols(["http/1.1"])
    async def handle(reader, writer):
        try:
            method, url, _ = (await reader.readline()).decode().split()
            await reader.readuntil(b"\r\n\r\n")
            name = url.split("?")[0].strip("/")
            if method != "GET" or name not in ("warm.html", "index.html", "screen.css", "hero.svg"):
                return
            lab.event("tcp-origin", name, writer.get_extra_info("peername")[0])
            body = (SITE / name).read_bytes()
            mime = {"html": "text/html", "css": "text/css", "svg": "image/svg+xml"}[name.split(".")[-1]]
            writer.write((f'HTTP/1.1 200 OK\r\nAlt-Svc: h3=":443"; ma=3600\r\nCache-Control: no-store\r\n'
                         f'Content-Type: {mime}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n').encode() + body)
            await writer.drain()
        except (ConnectionError, ValueError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
    class Echo(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, peer):
            self.transport.sendto(data, peer)

    echo, _ = await asyncio.get_running_loop().create_datagram_endpoint(Echo, local_addr=(ORIGIN, 9494))
    try:
        async with await asyncio.start_server(handle, ORIGIN, 443, ssl=ctx) as srv:
            Path("/tmp/http-up").touch()
            await srv.serve_forever()
    finally:
        echo.close()


class DevTools:
    def __init__(self, url):
        from urllib.parse import urlsplit
        path = urlsplit(url).path
        self.sock = socket.create_connection(("127.0.0.1", 9222), timeout=40)
        self.fp = self.sock.makefile("rb")
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:9222\r\nUpgrade: websocket\r\n"
                           f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        assert b"101" in self.fp.readline()
        while self.fp.readline() != b"\r\n":
            pass
        self.seq = 0

    def rpc(self, method, **params):
        self.seq += 1
        body = json.dumps({"id": self.seq, "method": method, "params": params}).encode()
        size = len(body)
        head = bytes([0x81]) + (bytes([size | 128]) if size < 126 else b"\xfe" + struct.pack("!H", size))
        key = os.urandom(4)
        self.sock.sendall(head + key + bytes(b ^ key[i % 4] for i, b in enumerate(body)))
        while True:
            head = self.fp.read(2)
            if len(head) != 2:
                raise ConnectionError("DevTools closed")
            size = head[1] & 127
            if size == 126:
                size = struct.unpack("!H", self.fp.read(2))[0]
            elif size == 127:
                size = struct.unpack("!Q", self.fp.read(8))[0]
            parsed = json.loads(self.fp.read(size))
            if parsed.get("id") == self.seq:
                if "error" in parsed:
                    raise RuntimeError(parsed["error"])
                return parsed["result"]

    def js(self, expression):
        return self.rpc("Runtime.evaluate", expression=expression, returnByValue=True)["result"].get("value")

    def close(self):
        self.fp.close()
        self.sock.close()


def tabs():
    conn = http.client.HTTPConnection("127.0.0.1", 9222, timeout=2)
    try:
        conn.request("GET", "/json/list")
        return json.load(conn.getresponse())
    except (OSError, ValueError):
        return []
    finally:
        conn.close()


FRONTS = ('hysteria2', 'trojan', 'anytls')
SCENARIOS = ('pass', 'disabled', 'reject', 'drop')


def chrome_flags(count):
    # Chromium's QUIC verifier restricts non-public roots separately from the TLS SPKI pin.
    # Its allowlist uses the hostname; forcing a transport is keyed by origin (including port).
    # Benchmarked hosts use only unused port 8443. Separate positive-control hostnames require HTTP/3.
    names = ['pos.world.test', *(f'{prefix}{p}-{i}-{s}.world.test' for p in FRONTS for i in range(count) for s in SCENARIOS for prefix in ('', 'cold-'))]
    forced = [name + ':8443' for name in names] + [f'h3-proof-{p}.world.test:443' for p in FRONTS]
    test_roots = '--origin-to-force-quic-on=' + ','.join(forced)
    return ["/browser/chrome", "--headless", "--no-sandbox", "--no-zygote", "--disable-gpu",
            "--disable-software-rasterizer", "--disable-dev-shm-usage", "--disable-background-networking",
            "--no-first-run", "--no-default-browser-check", "--disable-component-update",
            "--disable-features=DnsOverHttps", "--enable-quic", "--no-proxy-server",
            test_roots, "--ignore-certificate-errors-spki-list=" + Path("/spki").read_text(),
            "--log-net-log=/tmp/chrome-net.json", "--user-data-dir=/tmp/chrome-profile", "--remote-debugging-port=9222", "about:blank"]


def report_netlog(browser):
    if browser.poll() is None:
        browser.send_signal(signal.SIGTERM)
        try:
            browser.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    path = Path("/tmp/chrome-net.json")
    if not path.exists():
        return
    try:
        raw = path.read_text().rstrip(" \r\n,")
        try:
            doc = json.loads(raw)
        except ValueError:
            doc = json.loads(raw[:raw.rfind('\n')].rstrip(' ,') + ']}' )
    except ValueError as exc:
        print('Incomplete NetLog', str(exc), flush=True)
        return
    names = {v:k for k,v in doc["constants"]["logEventTypes"].items()}
    signals = {}
    examples = []
    closed = []
    for event in doc["events"]:
        name = names[event["type"]]
        if name in ('QUIC_SESSION_CLOSED','QUIC_SESSION_CONNECTION_CLOSE_FRAME_SENT','QUIC_SESSION_CERTIFICATE_VERIFY_FAILED','QUIC_SESSION_CONNECTION_CLOSE_FRAME_RECEIVED') and len(closed)<8:
            closed.append((name,event.get('params')))
        if any(s in name for s in ("QUIC", "ALTERNATIVE_SERVICE", "ALT_SVC")):
            signals[name] = signals.get(name, 0) + 1
            if len(examples) < 16 and any(s in name for s in ("HOST", "JOB", "BROKEN", "FAILED")):
                examples.append((name, event.get("params")))
    print("NETLOG", json.dumps(signals), json.dumps(examples), flush=True)
    print('QUIC-CLOSE',json.dumps(closed),flush=True)


def measure(site, cold=False):
    dev = DevTools(tabs()[0]["webSocketDebuggerUrl"])
    try:
        dev.rpc("Network.enable")
        dev.rpc("Network.setCacheDisabled", cacheDisabled=True)
        result_times = {}
        for page in (("index.html",) if cold else ("warm.html", "index.html")):
            url = f"https://{site}/{page}"
            result = dev.rpc("Page.navigate", url=url)
            if result.get("errorText"):
                raise RuntimeError(result["errorText"])
            wait(lambda: dev.js("document.readyState==='complete' && location.href===" + json.dumps(url)), 30, url)
            if page == "warm.html":
                result_times["discovery_ttfb_ms"] = dev.js("performance.getEntriesByType('navigation')[0].responseStart")
                if Path("/tmp/using-gate").exists():
                    Path("/tmp/discovered").touch()
                    wait(lambda: not Path("/tmp/discovered").exists(), 15, "guest packet counters")
            if page == "index.html":
                wait(lambda: dev.js("performance.getEntriesByName('first-contentful-paint').length > 0"), 15, "FCP")
                observed = dev.js("""(() => {const n=performance.getEntriesByType('navigation')[0];
                  return {protocol:n.nextHopProtocol, ttfb:n.responseStart, load:n.loadEventEnd,
                    fcp:performance.getEntriesByName('first-contentful-paint')[0].startTime,
                    assets:performance.getEntriesByType('resource').map(x=>[new URL(x.name).pathname,x.nextHopProtocol]),
                    visible:document.querySelector('h1')?.textContent, pixels:document.querySelector('img')?.naturalWidth};})()""")
                if observed.get("visible") != "World fixture ready":
                    raise AssertionError((observed, dev.js("document.body?.innerText?.slice(0,500)")))
                assert observed["pixels"] == 96 and {i[0] for i in observed["assets"]} >= {"/screen.css", "/hero.svg"}
                observed.update(result_times)
                Path("/tmp/measured").write_text(json.dumps(observed))
                print("MEASURE", json.dumps(observed), flush=True)
                return
    finally:
        dev.close()


def endpoint(host):
    if host in (ORIGIN, lab.ORIGIN6):
        return host
    if host.lower().endswith(".world.test"):
        return ORIGIN
    raise ValueError("unexpected target in synthetic landing: " + host)


def header(host, port):
    addr = ipaddress.ip_address(host)
    return b"\x00\x00\x00" + bytes([1 if addr.version == 4 else 4]) + addr.packed + port.to_bytes(2, "big")


class LandingRelay(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport
        self.front_peer = None
        self.target = None

    def datagram_received(self, data, peer):
        if self.target == peer:
            self.transport.sendto(header(*peer) + data, self.front_peer)
            return
        # Allow only a front source using this authenticated association.
        lab.event("relay-received", "udp", peer[0])
        if peer[0] != FRONT or len(data) < 8 or data[:3] != bytes(3):
            return
        kind = data[3]
        if kind == 3:
            size = data[4]
            pos = 5 + size
            host = data[5:pos].decode()
        else:
            size = {1: 4, 4: 16}[kind]
            pos = 4 + size
            host = str(ipaddress.ip_address(data[4:pos]))
        port = int.from_bytes(data[pos:pos + 2], "big")
        if port not in (443, 9494):
            return
        self.front_peer = peer
        self.target = (endpoint(host), port)
        if Path("/tmp/udp-mode").read_text() != "drop":
            self.transport.sendto(data[pos + 2:], self.target)


async def landing():
    serial = 0
    async def handle(reader, writer):
        nonlocal serial
        serial += 1
        connection = serial
        peer = writer.get_extra_info("peername")[0]
        lab.event("landing", connection, peer)
        udp = remote = None
        authenticated = False
        accepted_at = time.monotonic()
        try:
            if Path("/chain.py").is_file():
                silent = Path("/tmp/silent-unused")
                phase = silent.read_text() if silent.exists() else None
                if phase == "prime":
                    silent.write_text("standby")
                elif phase == "standby":
                    silent.unlink()
                greeting = reader.readexactly(1)
                if Path("/tmp/close-unused").exists():
                    greeting = asyncio.wait_for(greeting, 1)
                version = (await greeting)[0]
                lab.event("landing-data", connection, peer)
                if phase == "standby" or (phase == "" and time.monotonic() - accepted_at > 1):
                    lab.event("landing-silent", connection, peer)
                    # Read to EOF without answering the method. Credentials and
                    # destination bytes must never be replayed from this stream.
                    tail = await reader.readexactly(2)
                    try:
                        extra = await reader.read(1)
                    except ConnectionResetError:
                        extra = b""
                    lab.event("silent-greeting-only" if (version, tail, extra) == (5, bytes([1, 2]), b"")
                              else "silent-unexpected-data", connection, peer)
                    return
                count = (await reader.readexactly(1))[0]
            else:
                version, count = await reader.readexactly(2)
            assert version == 5 and 2 in await reader.readexactly(count)
            if Path("/chain.py").is_file():
                lab.event("method", "greeting", peer)
            writer.write(b"\x05\x02")
            method_at = time.monotonic()
            auth_header = reader.readexactly(2)
            if Path("/tmp/close-unused").exists():
                auth_header = asyncio.wait_for(auth_header, 1)
            version, size = await auth_header
            assert version == 1 and await reader.readexactly(size) == b"user"
            assert await reader.readexactly((await reader.readexactly(1))[0]) == b"fixture"
            if Path("/chain.py").is_file():
                authenticated = True
                lab.event("landing-auth", connection, peer)
                # Inject only after a parked method, once the real request's
                # credentials arrive. Newly negotiated raw/cold streams work.
                fault = Path("/tmp/parked-auth-fault")
                if fault.exists() and time.monotonic() - method_at > 1:
                    mode = fault.read_text()
                    lab.event("parked-auth-fault", connection, mode)
                    if mode == "silence":
                        assert await reader.read(1) == b""
                    return
            writer.write(b"\x01\x00")
            version, cmd, zero, kind = await reader.readexactly(4)
            assert version == 5 and not zero
            host, port = await lab.target(reader, kind)
            if cmd == 3:
                lab.event("associate", "udp", peer)
                if Path("/tmp/udp-mode").read_text() == "reject":
                    writer.write(b"\x05\x07\x00\x01" + bytes(6))
                    await writer.drain()
                    return
                udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                    LandingRelay, local_addr=(LANDING, 0))
                bound_port = udp.get_extra_info("sockname")[1]
                writer.write(b"\x05\x00\x00\x01" + socket.inet_aton(LANDING) + bound_port.to_bytes(2, "big"))
                await writer.drain()
                await reader.read()
            elif cmd == 1:
                assert port == 443
                lab.event("tcp-route", host, peer)
                up, remote = await asyncio.open_connection(endpoint(host), port, local_addr=(LANDING, 0))
                writer.write(b"\x05\x00\x00\x01" + bytes(6))
                await writer.drain()
                await asyncio.gather(lab.relay(reader, remote), lab.relay(up, writer))
        except (OSError, asyncio.IncompleteReadError, ValueError):
            pass
        finally:
            if Path("/chain.py").is_file() and not authenticated:
                lab.event("landing-unused-close", connection, peer)
            if udp:
                udp.close()
            if remote:
                remote.close()
            writer.close()
    async with await asyncio.start_server(handle, LANDING, lab.EXIT_PORT) as s:
        Path("/tmp/landing-up").touch()
        await s.serve_forever()


def config_files():
    wctl = Path("/tmp/wctl")
    wctl.mkdir(mode=0o700)
    profiles = {}
    for proto in FRONTS:
        node = {"name": "front", "type": proto, "server": FRONT, "port": FRONT_PORT, "sni": "localhost",
                "ca-str": Path("/ca.pem").read_text(), "udp": True, "password": "front-test"}
        exit_node = {"name": "exit", "type": "socks5", "server": LANDING, "port": lab.EXIT_PORT, "udp": True,
                     "username": "user", "password": "fixture", "dialer-proxy": "front"}
        for strategy in ("pass", "disabled"):
            filename = f"/tmp/{proto}-{strategy}.json"
            profiles[proto + "-" + strategy] = filename
            Path(filename).write_text(json.dumps({"proxies": [node, {**exit_node, "udp": strategy != "disabled"}],
                 "proxy-groups": [{"name": "route", "type": "select", "proxies": ["exit"]}],
                 "rules": ["DOMAIN-SUFFIX,world.test,route", f"IP-CIDR,{ORIGIN}/32,route,no-resolve", "MATCH,REJECT"]}))
        inbound = {"type": proto, "listen": FRONT, "listen_port": FRONT_PORT,
                   "users": [{"name": "test", "password": "front-test"}],
                   "tls": {"enabled": True, "certificate_path": "/server.pem", "key_path": "/server.key"}}
        Path(f"/tmp/{proto}.server").write_text(json.dumps({"log": {"level": "warn"}, "inbounds": [inbound],
            "outbounds": [{"type": "direct", "tag": "peer", "inet4_bind_address": FRONT}], "route": {"final": "peer"}}))
    Path("/tmp/managed").write_text(json.dumps({"profiles": profiles, "active": "hysteria2-pass",
        "control_socket": lab.SOCKET, "listen": "127.0.0.1:18100", "transparent_udp": True,
        "transparent_listen": ["127.0.0.1:18101", "[::1]:18101"],
        "dns_listen": ["10.73.1.1:1853", "[fd73:1::1]:1853"], "connect_timeout_ms": 4000,
        "quic_initial_timeout_ms": int(Path('/quic-budget').read_text())}))


def arm_witness():
    for where, interface in (("peer", "peer0"), ("client", "client0")):
        if where == "peer":
            rules = [f'iifname "{interface}" ip daddr {LANDING} counter comment "bypass_exit"',
                     f'iifname "{interface}" ip daddr {ORIGIN} counter comment "bypass_target"']
            chain = "prerouting"
        else:
            rules = [f'oifname "{interface}" udp dport 443 counter comment "quic"']
            chain = "output"
        script = "table inet witness {\n chain path {\n type filter hook " + chain + " priority -300; policy accept;\n"
        script += "\n".join(rules) + "\n }\n}\n"
        subprocess.run(ns(where, "nft", "-f", "-"), check=True, input=script.encode())


def wire(where):
    lines = subprocess.check_output(ns(where, "nft", "list", "chain", "inet", "witness", "path"), text=True)
    return {n: int(c) for c, n in re.findall(r'counter packets (\d+) bytes \d+ comment "(\w+)"', lines)}


def browser_case(host, cold=False):
    marker = Path("/tmp/discovered")
    marker.unlink(missing_ok=True)
    Path("/tmp/measured").unlink(missing_ok=True)
    before = wire('client')['quic']
    with subprocess.Popen(ns("client", sys.executable, __file__, "cold" if cold else "measure", host)) as worker:
        try:
            if not cold:
                wait(marker.exists, 45, "browser TLS / first document", worker)
                before = wire("client")["quic"]
                marker.unlink()
            if worker.wait(timeout=50) != 0:
                raise AssertionError("browser timing failed")
        finally:
            lab.kill(worker)
    result = json.loads(Path("/tmp/measured").read_text())
    result["observed_udp443"] = wire("client")["quic"] - before
    return result


def ctl(*args):
    return subprocess.check_output(["/world-core", "ctl", lab.SOCKET, *args], text=True, timeout=15)


def failed_front():
    addrinfo = socket.getaddrinfo("offline.world.test", 443, socket.AF_INET, socket.SOCK_STREAM)
    ip = addrinfo[0][4][0]
    assert not ip.startswith("10.73."), "client did not receive a synthetic IP"
    with socket.socket() as tcp:
        tcp.settimeout(2)
        try:
            tcp.connect((ip, 443))
            tcp.sendall(b"offline fixture")
            assert not tcp.recv(1), "unexpected upstream TCP payload"
        except (ConnectionError, TimeoutError):
            pass
    with socket.socket(type=socket.SOCK_DGRAM) as udp:
        udp.settimeout(1.5)
        udp.connect((ip, 9494))
        udp.send(b"offline fixture")
        try:
            udp.recv(2048)
            raise AssertionError("unexpected upstream UDP payload")
        except OSError:
            pass


def failover_probe():
    """Use targets reachable even by an erroneous direct dial, including an already-open UDP flow."""
    fake = socket.getaddrinfo('offline.world.test', 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    assert ipaddress.ip_address(fake) in ipaddress.ip_network('198.18.0.0/15'), fake
    tls = ssl.create_default_context(cafile='/ca.pem')
    with ExitStack() as sockets:
        flows = []
        for target in (fake, ORIGIN):
            udp = sockets.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            udp.settimeout(3)
            udp.connect((target,9494))
            udp.send(b'before loss')
            assert udp.recv(100) == b'before loss'
            flows.append((target,udp))
            with tls.wrap_socket(socket.create_connection((target,443),timeout=4),server_hostname='offline.world.test') as tcp:
                tcp.sendall(b'GET /warm.html HTTP/1.1\r\nHost: offline.world.test\r\nConnection: close\r\n\r\n')
                assert b'200 OK' in tcp.recv(256)
        Path('/tmp/loss-ready').touch()
        wait(lambda: Path('/tmp/loss-go').exists(), 10, 'front stop')
        for target, existing in flows:
            fresh = sockets.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            fresh.settimeout(1.5)
            fresh.connect((target,9494))
            for udp in (existing, fresh):
                udp.settimeout(1.5)
                udp.send(b'after loss')
            for udp in (existing, fresh):
                try:
                    response = udp.recv(128)
                except OSError:
                    continue
                raise AssertionError(('UDP escaped after front loss', target,response))
            try:
                with tls.wrap_socket(socket.create_connection((target,443),timeout=2),server_hostname='offline.world.test'):
                    pass
            except OSError:
                continue
            raise AssertionError(('TLS connected after front loss',target))


def run_protected(stack, count, loss_only=False):
    scenarios = ('drop',) if Path('/drop-control').exists() else SCENARIOS
    if Path('/pass-drop').exists():
        scenarios = ('pass', 'drop')
    if Path('/explicit-refusal').exists():
        scenarios = ('disabled', 'reject')
    fronts = [Path('/front-filter').read_text()] if Path('/front-filter').exists() else FRONTS
    arm_witness()
    Path("/tmp/udp-mode").write_text("pass")
    p = spawn(stack, *ns("peer", sys.executable, __file__, "landing"), label="landing")
    wait(Path("/tmp/landing-up").exists, 10, "SOCKS5", p)
    subprocess.run(ns("client", sys.executable, __file__, "canaries"), check=True)
    baseline = wire("peer")
    assert baseline["bypass_exit"] and baseline["bypass_target"], baseline
    config_files()
    core = spawn(stack, "/world-core", "/tmp/managed", label="core")
    wait(Path(lab.SOCKET).exists, 12, "core", core)
    ctl("status")
    subprocess.run(["sh", "/transparent.sh", "start", "lan0", "18101", "1853"], check=True)
    Path("/tmp/using-gate").touch()
    diag = 'table inet dns_watch {\nchain path {type filter hook prerouting priority -152; policy accept;\n'
    for match in ('ct status dnat', 'ct original proto-dst 53', 'udp dport 1853', 'fib daddr type local', 'socket mark 0x02000000'):
        diag += f'iifname "lan0" meta l4proto udp {match} counter\n'
    subprocess.run(['nft','-f','-'],input=(diag+'}\n}').encode(),check=True)
    try:
        subprocess.run(ns("client", sys.executable, __file__, "dns-check"), check=True)
    finally:
        subprocess.run(['nft','list','table','inet','dns_watch'])
        subprocess.run(['nft','list','table','inet','elysium_world_core_v1'])
    results = []
    for proto in fronts:
        front = spawn(stack, *ns("peer", "/sing-box", "run", "-c", f"/tmp/{proto}.server"), label=proto)
        time.sleep(.5)
        assert front.poll() is None, proto
        if loss_only:
            ctl('apply',proto+'-pass')
            for marker in ('loss-ready','loss-go'):
                (ROOT/marker).unlink(missing_ok=True)
            probe = spawn(stack,*ns('client',sys.executable,__file__,'loss-probe'),label=proto+'-loss')
            wait((ROOT/'loss-ready').exists,25,'healthy protected domain and numeric destination',probe)
            lab.kill(front)
            (ROOT/'loss-go').touch()
            assert probe.wait(timeout=30) == 0, proto
            assert wire('peer') == baseline, (proto,wire('peer'),baseline)
            print('PASS FRONT LOSS',proto,'healthy TCP+UDP, then fresh TCP and fresh/live UDP blocked for fake and literal destination',wire('peer'),flush=True)
            continue
        for i in range(count):
            for scenario in scenarios:
                strategy = "disabled" if scenario == "disabled" else "pass"
                Path("/tmp/udp-mode").write_text(scenario)
                ctl("apply", f"{proto}-{strategy}")
                if i == 0 and scenario == 'pass':
                    subprocess.run(ns('client',sys.executable,__file__,'echo-check'),check=True)
                    subprocess.run(ns('client',sys.executable,__file__,'h3-check',proto),check=True)
                # A new origin has no browser connection, cached QUIC failure or asset from a preceding sample.
                host = f"{proto}-{i}-{scenario}.world.test"
                record = browser_case(host)
                print("CASE", proto, scenario, i, json.dumps(record), flush=True)
                assert record["observed_udp443"] > 0, "no browser QUIC attempt observed on client interface"
                protocols = {record['protocol'], *(p for _, p in record['assets'])}
                if scenario != 'pass':
                    assert 'h3' not in protocols, record
                record['new_origin'] = browser_case('cold-' + host, cold=True)
                if scenario != 'pass':
                    assert all(p != 'h3' for _,p in record['new_origin']['assets'])
                results.append(dict(front=proto, scenario=scenario, sample=i, **record))
        Path("/tmp/udp-mode").write_text("pass")
        lab.kill(front)
        subprocess.run(ns("client", sys.executable, __file__, "offline"), check=True)
        assert wire("peer") == baseline
        print("OFFLINE", proto, "no direct packets to landing or target", flush=True)
    if loss_only:
        return
    print("RESULT_JSON", json.dumps(results), flush=True)
    for proto in fronts:
        for scenario in scenarios:
            values = [round(r['fcp']) for r in results if r['front']==proto and r['scenario']==scenario]
            print('FCP_MS',proto,scenario,'samples',values,'median',statistics.median(values),'max',max(values),flush=True)
            cold_values = [round(r['new_origin']['fcp']) for r in results if r['front']==proto and r['scenario']==scenario]
            print('NEW_ORIGIN_MS',proto,scenario,'samples',cold_values,'median',statistics.median(cold_values),'max',max(cold_values),flush=True)
    print("PASS bypass controls and final witness", baseline, wire("peer"), flush=True)


def front_delay():
    path = Path('/front-rtt-ms')
    if not path.exists():
        return
    target_ms = int(path.read_text())
    def measure():
        ping = subprocess.check_output(['busybox', 'ping', '-c', '4', '-W', '3', FRONT], text=True)
        samples = [float(x) for x in re.findall(r'time[=<]([.\d]+) ms', ping)]
        if len(samples) != 4:
            raise RuntimeError('incomplete front RTT probe: ' + ping)
        return samples
    original = measure()
    for prefix, iface in (([], 'wan0'), (['ip', 'netns', 'exec', 'peer'], 'peer0')):
        subprocess.run([*prefix, 'tc', 'qdisc', 'replace', 'dev', iface, 'root', 'netem',
                        'delay', f'{target_ms / 2:g}ms', 'limit', '4096'], check=True)
    delayed = measure()
    print('FRONT_RTT_MS', json.dumps(dict(requested=target_ms, baseline=original, observed=delayed)), flush=True)
    if not target_ms * .9 <= statistics.median(delayed) - statistics.median(original) <= target_ms * 1.2:
        raise RuntimeError('measured RTT did not match configured netem delay')


def main(mode, count):
    with ExitStack() as stack:
        lab.topology()
        front_delay()
        setup_files()
        print("BROWSER", subprocess.check_output(["/browser/chrome", "--version"], env=CHROME_ENV, text=True), flush=True)
        print("REFERENCE", subprocess.check_output(["/sing-box", "version"], text=True).splitlines()[0], flush=True)
        if mode in ("chain", "chain-loss", "chain-smoke", "chain-idle", "udp-cache", "chain-attribution"):
            import chain
            chain.run(stack, mode, count)
            return
        spawn(stack, *ns("peer", "/h3-origin", ORIGIN + ":443", "/server.pem", "/server.key", str(SITE)), label="quic")
        p = spawn(stack, *ns("peer", sys.executable, __file__, "http"), label="http")
        wait(Path("/tmp/http-up").exists, 10, "HTTP1 server", p)
        Path("/etc/hosts").write_text(f"127.0.0.1 localhost\n{ORIGIN} pos.world.test\n")
        if mode == 'failover':
            Path('/etc/netns/client/hosts').write_text('127.0.0.1 localhost\n')
            with Path('/etc/hosts').open('a') as hosts:
                hosts.write(f'{ORIGIN} offline.world.test\n')
            assert socket.gethostbyname('offline.world.test')==ORIGIN
            run_protected(stack,count,loss_only=True)
            return
        browser = spawn(stack, *ns("client", *chrome_flags(count)), label="chrome", env=CHROME_ENV)
        stack.callback(report_netlog, browser)
        p = subprocess.run(ns("client", sys.executable, __file__, "ready"), timeout=120)
        if p.returncode:
            raise RuntimeError(f"browser failed readiness, process {browser.poll()}")
        if mode == "platform":
            return
        subprocess.run(ns("client", sys.executable, __file__, "measure", "pos.world.test"), check=True)
        if mode == "full":
            run_protected(stack, count)


if __name__ == "__main__":
    mode, *rest = sys.argv[1:]
    if mode == "http":
        asyncio.run(http_origin())
    elif mode in ("measure",'cold'):
        measure(rest[0],cold=mode=='cold')
    elif mode == "ready":
        wait(tabs, 100, "Chromium DevTools")
    elif mode == "landing":
        asyncio.run(landing())
    elif mode == "offline":
        failed_front()
    elif mode == 'loss-probe':
        failover_probe()
    elif mode == "canaries":
        for dst, port in ((LANDING,lab.EXIT_PORT),(ORIGIN,443)):
            with socket.create_connection((dst,port),timeout=3):
                pass
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.sendto(b"direct baseline", (LANDING, 9450))
            sock.settimeout(3)
            sock.sendto(b"direct baseline", (ORIGIN, 9494))
            assert sock.recvfrom(100)[0]==b'direct baseline'
        # Let TCP cleanup from the positive controls settle before recording the protected baseline.
        time.sleep(.4)
    elif mode == 'echo-check':
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.settimeout(7)
            sock.connect(('echo.world.test',9494))
            sock.send(b'protected echo')
            assert sock.recv(128)==b'protected echo'
        print('UDP-ECHO through front and authenticated landing',flush=True)
    elif mode == 'h3-check':
        host = f'h3-proof-{rest[0]}.world.test'
        url = f'https://{host}/warm.html'
        dev = DevTools(tabs()[0]['webSocketDebuggerUrl'])
        try:
            nav = dev.rpc('Page.navigate',url=url)
            assert not nav.get('errorText'), nav
            wait(lambda: dev.js("location.href==="+json.dumps(url)+" && document.readyState==='complete'"),20,'forced HTTP3 control')
            assert dev.js("performance.getEntriesByType('navigation')[0].nextHopProtocol")=='h3'
            print('HTTP3 positive control',host,flush=True)
        finally:
            dev.close()
    elif mode == "dns-check":
        for kind in (1, 28, 65):
            req = bytes.fromhex('123401000001000000000000') + b'\x04boot\x05world\x04test\0' + struct.pack('!HH', kind, 1)
            with socket.socket(type=socket.SOCK_DGRAM) as dns:
                dns.settimeout(3)
                dns.sendto(req, ('10.73.1.1',53))
                print('DNS',kind,dns.recvfrom(1024)[0].hex(),flush=True)
        print('LIBC DNS',socket.getaddrinfo('boot.world.test', 443, type=socket.SOCK_STREAM),flush=True)
    elif mode == "run":
        try:
            main(rest[0], int(rest[1]))
        except BaseException:
            if lab.EVENTS.exists():
                print('TRACE',lab.EVENTS.read_text()[-1600:],flush=True)
            for path in ROOT.glob("*.log"):
                print(path, path.read_bytes()[-1500:].decode(errors="replace"), flush=True)
            raise
