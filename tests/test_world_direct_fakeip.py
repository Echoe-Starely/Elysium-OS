"""Run as root under Linux 'unshare -n' with the signed parent and candidate Mihomo cores."""
import argparse
from collections import Counter
from contextlib import contextmanager
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time


REAL = "127.0.0.2"
CLIENT = "127.0.0.3"
POOL = "198.18.0.0/16"
SYNTHETIC = "198.18.42.42"
V6_POOL = "fd31:1218::/112"
V6_SYNTHETIC = "fd31:1218::42"
OTHER = "198.19.42.42"
PORT = 8443
MIXED = 17890
DNS = 15353
UPSTREAM = 15354
PROXY = 11080
CONTROLLER = 19090


def serve(server, handler, udp=False):
    def loop():
        while True:
            if udp:
                payload, peer = server.recvfrom(65535)
                reply = handler(payload)
                if reply:
                    server.sendto(reply, peer)
            else:
                conn, _ = server.accept()
                threading.Thread(target=worker, args=(conn,), daemon=True).start()

    def worker(conn):
        with conn:
            conn.settimeout(2)
            try:
                handler(conn)
            except (OSError, EOFError):
                pass

    threading.Thread(target=loop, daemon=True).start()


def bind(address, port, udp=False):
    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, kind)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((address, port))
    if not udp:
        sock.listen()
    return sock


def readn(conn, n):
    data = bytearray()
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return bytes(data)


def addr_field(host):
    try:
        ip = ipaddress.ip_address(host)
        return (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
    except ValueError:
        host = host.encode()
        return bytes([3, len(host)]) + host


def socks_addr(conn, kind):
    if kind == 3:
        return readn(conn, readn(conn, 1)[0]).decode()
    return str(ipaddress.ip_address(readn(conn, 4 if kind == 1 else 16)))


def socks(conn, cmd, host, port):
    conn.sendall(b"\x05\x01\x00")
    assert readn(conn, 2) == b"\x05\x00"
    conn.sendall(bytes([5, cmd, 0]) + addr_field(host) + struct.pack("!H", port))
    version, result, _, kind = readn(conn, 4)
    assert version == 5 and result == 0
    return socks_addr(conn, kind), struct.unpack("!H", readn(conn, 2))[0]


def query(host, kind=1):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in host.split("."))
    request = struct.pack("!6H", 1218, 256, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", kind, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.sendto(request, ("127.0.0.1", DNS))
        response = sock.recv(2048)
    assert int.from_bytes(response[6:8], "big") == 1, (host, response)
    return str(ipaddress.ip_address(response[-(4 if kind == 1 else 16):]))


def dns_answer(msg):
    labels, end = [], 12
    while msg[end]:
        size = msg[end]
        labels.append(msg[end + 1:end + 1 + size].decode())
        end += 1 + size
    kind = int.from_bytes(msg[end + 1:end + 3], "big")
    name = ".".join(labels)
    records = []
    if kind == 1:
        records = {"mixed.fixture.test": [SYNTHETIC, REAL], "move.fixture.test": [OTHER],
                   "synthetic.fixture.test": [SYNTHETIC]}.get(name, [REAL])
    header = msg[:2] + struct.pack("!5H", 0x8180, 1, len(records), 0, 0)
    return header + msg[12:end + 5] + b"".join(
        b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + socket.inet_aton(ip)
        for ip in records)


class Lab:
    def __init__(self):
        self.destinations = Counter()
        self.pools = tuple(map(ipaddress.ip_network, (POOL, V6_POOL)))
        self.lock = threading.Lock()
        self.packet_started = threading.Event()
        serve(bind("127.0.0.1", UPSTREAM, True), dns_answer, True)
        serve(bind("127.0.0.1", PROXY), self.proxy)
        for ip in [REAL, SYNTHETIC, V6_SYNTHETIC, OTHER]:
            serve(bind(ip, PORT), self.echo)
            serve(bind(ip, PORT, True), lambda data: b"origin" if data else None, True)
        threading.Thread(target=self.capture, daemon=True).start()
        assert self.packet_started.wait(2)

    def proxy(self, c):
        assert readn(c, 1) == b"\x05"
        readn(c, readn(c, 1)[0])
        c.sendall(b"\x05\x00")
        _, cmd, _, kind = readn(c, 4)
        assert cmd == 1
        socks_addr(c, kind)
        readn(c, 2)
        c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        if c.recv(65535):
            c.sendall(b"proxy")

    @staticmethod
    def echo(c):
        if c.recv(65535):
            c.sendall(b"origin")

    def capture(self):
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as sock:
            sock.bind(("lo", 0))
            self.packet_started.set()
            while True:
                pkt, address = sock.recvfrom(65535)
                if address[2] != socket.PACKET_HOST:
                    continue
                proto = pkt[12:14]
                if proto == b"\x08\x00":
                    src, dst = (str(ipaddress.ip_address(pkt[i:i + 4])) for i in (26, 30))
                    protocol, start = pkt[23], 14 + (pkt[14] & 15) * 4
                elif proto == b"\x86\xdd":
                    src, dst = (str(ipaddress.ip_address(pkt[i:i + 16])) for i in (22, 38))
                    protocol, start = pkt[20], 54
                else:
                    continue
                if src == CLIENT or protocol not in (6, 17):
                    continue
                port = int.from_bytes(pkt[start + 2:start + 4], "big")
                if port not in (PORT, PROXY):
                    continue
                if protocol == 6 and pkt[start + 13] & 0x12 != 2:
                    continue
                kind = "tcpSyn" if protocol == 6 else "udpDatagram"
                pool = any(ipaddress.ip_address(dst) in p for p in self.pools)
                dest = "fakePool" if pool else "proxy" if port == PROXY else "real"
                with self.lock:
                    self.destinations[f"{dest}.{kind}"] += 1

    def snapshot(self):
        with self.lock:
            return self.destinations.copy()


def client_hello(host):
    outbound = ssl.MemoryBIO()
    tls = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), outbound, server_hostname=host)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        return outbound.read()
    raise AssertionError("missing TLS ClientHello")


def tcp(host, name="origin.fixture.test", transparent=False):
    try:
        with socket.create_connection((host, PORT) if transparent else ("127.0.0.1", MIXED),
                                      timeout=1.6, source_address=(CLIENT, 0)) as sock:
            if not transparent:
                socks(sock, 1, host, PORT)
            sock.sendall(client_hello(name))
            return sock.recv(15).decode()
    except (ConnectionError, EOFError, TimeoutError):
        return ""


@contextmanager
def udp_association():
    with socket.create_connection(("127.0.0.1", MIXED), timeout=1) as c:
        relay = socks(c, 3, "0.0.0.0", 0)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((CLIENT, 0))
            sock.settimeout(0.5)
            def send(host):
                sock.sendto(b"\0\0\0" + addr_field(host) + struct.pack("!H", PORT) + b"test", relay)
                try:
                    return "origin" if sock.recv(1500).endswith(b"origin") else ""
                except TimeoutError:
                    return ""
            yield send


def udp(host):
    with udp_association() as send:
        return send(host)


def config(transparent_ip=None):
    return {
        "mixed-port": MIXED, "allow-lan": False, "mode": "rule", "ipv6": True,
        "log-level": "debug", "external-controller": f"127.0.0.1:{CONTROLLER}",
        "profile": {"store-selected": False, "store-fake-ip": False},
        "listeners": ([{"name": "world-transparent", "type": "tproxy", "listen": transparent_ip,
                        "port": PORT, "udp": True}] if transparent_ip else []),
        "sniffer": {"enable": True, "parse-pure-ip": True, "override-destination": False,
                    "sniff": {"TLS": {"ports": [PORT]}}},
        "dns": {"enable": True, "ipv6": True, "listen": f"127.0.0.1:{DNS}",
                "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
                "fake-ip-range6": "fd31:1218::1/112", "nameserver": [f"127.0.0.1:{UPSTREAM}"]},
        "proxies": [{"name": "FixtureProxy", "type": "socks5", "server": "127.0.0.1", "port": PROXY}],
        "proxy-groups": [{"name": "Auto", "type": "url-test", "proxies": ["FixtureProxy"],
                          "url": "http://127.0.0.1/health", "interval": 0, "lazy": True}],
        "rules": ["DOMAIN,proxy.fixture.test,FixtureProxy", "DOMAIN,reject.fixture.test,REJECT",
                  "DOMAIN,auto.fixture.test,Auto",
                  "MATCH,DIRECT"],
    }


def controller(method, path, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", CONTROLLER, timeout=1)
    try:
        conn.request(method, path, json.dumps(body) if body else None, {"Content-Type": "application/json"})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


@contextmanager
def core(binary, folder, cfg):
    path = folder / "config.yaml"
    path.write_text(json.dumps(cfg))
    with (folder / "run.log").open("ab") as log:
        proc = subprocess.Popen([str(binary), "-d", str(folder), "-f", str(path)], stdout=log, stderr=log)
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError((folder / "run.log").read_text()[-3500:])
                try:
                    has_dns = f"0100007F:{DNS:04X}" in Path("/proc/net/udp").read_text()
                    if has_dns and controller("GET", "/version")[0] == 200:
                        break
                except OSError:
                    pass
                time.sleep(0.04)
            else:
                raise RuntimeError("core startup timed out")
            yield
        except Exception:
            print((folder / "run.log").read_text()[-3200:], file=sys.stderr)
            raise
        finally:
            proc.terminate()
            proc.wait(timeout=6)


def check_version(lab, binary, parent, folder):
    rows = {}

    def test(name, run, expect, syn=0, datagram=0, real_syn=0, real_udp=0, proxy_syn=0):
        start = lab.snapshot()
        tick = time.monotonic()
        response = run()
        elapsed = round((time.monotonic() - tick) * 1000, 1)
        time.sleep(0.04)
        counts = lab.snapshot() - start
        expected = {"fakePool.tcpSyn": syn, "fakePool.udpDatagram": datagram,
                    "real.tcpSyn": real_syn, "real.udpDatagram": real_udp, "proxy.tcpSyn": proxy_syn}
        observed = {k: counts[k] for k in expected}
        rows[name] = {"clientReply": response or "closed-or-dropped", "elapsedMs": elapsed, **observed}
        assert response == expect and observed == expected, (name, rows[name], expected, (folder / "run.log").read_text()[-2600:])

    with core(binary, folder, config()):
        old_ip = query("origin.fixture.test")
        assert ipaddress.ip_address(old_ip) in ipaddress.ip_network(POOL)
        test("mapped-direct", lambda: tcp(old_ip), "origin", real_syn=1)
        proxy_ip = query("proxy.fixture.test")
        test("mapped-proxy", lambda: tcp(proxy_ip, "proxy.fixture.test"), "proxy", proxy_syn=1)
        auto_ip = query("auto.fixture.test")
        test("automatic-policy-group", lambda: tcp(auto_ip, "auto.fixture.test"), "proxy", proxy_syn=1)
        reject_ip = query("reject.fixture.test")
        test("mapped-reject", lambda: tcp(reject_ip, "reject.fixture.test"), "")
        test("real-ip-outside-pool", lambda: tcp(OTHER), "origin", real_syn=1)
        test("ipv6-stale", lambda: tcp(V6_SYNTHETIC), "origin" if parent else "", syn=int(parent))
        test("udp-real", lambda: udp(REAL), "origin", real_udp=1)
        test("udp-upstream-synthetic", lambda: udp("synthetic.fixture.test"),
             "origin" if parent else "", datagram=int(parent))
        if not parent:
            test("mixed-dns-tcp", lambda: tcp("mixed.fixture.test"), "origin", real_syn=1)
            test("mixed-dns-udp", lambda: udp("mixed.fixture.test"), "origin", real_udp=1)
        cfg = config()
        cfg["rules"] = ["DOMAIN,origin.fixture.test,FixtureProxy", "MATCH,DIRECT"]
        assert controller("PUT", "/configs?force=true", {"payload": json.dumps(cfg)})[0] == 204
        test("reloaded-policy-on-mapped-address", lambda: tcp(old_ip), "proxy", proxy_syn=1)
        with udp_association() as send:
            test("udp-association-before-pool-change", lambda: send("move.fixture.test"), "origin", real_udp=1)
            cfg["dns"]["fake-ip-range"] = "198.19.0.1/16"
            assert controller("PUT", "/configs?force=true", {"payload": json.dumps(cfg)})[0] == 204
            lab.pools = tuple(map(ipaddress.ip_network, ("198.19.0.0/16", V6_POOL)))
            test("udp-association-after-pool-change", lambda: send("move.fixture.test"),
                 "origin" if parent else "", datagram=int(parent))
            test("udp-association-still-usable", lambda: send(REAL), "origin", real_udp=1)
        lab.pools = tuple(map(ipaddress.ip_network, (POOL, V6_POOL)))
    cfg = config(old_ip)
    with core(binary, folder, cfg):
        # Binding the actual TPROXY listener to the saved address delivers the original destination
        # in the same Linux socket metadata as transparent interception, with no gateway attached.
        # An old core dials its listener again; the accepted connection is handled by loop detection.
        if parent:
            test("restart-native-tproxy-stale", lambda: tcp(old_ip, transparent=True), "", syn=1)
        else:
            log_offset = (folder / "run.log").stat().st_size
            test("restart-native-tproxy-stale", lambda: tcp(old_ip, transparent=True), "")
            assert rows["restart-native-tproxy-stale"]["elapsedMs"] < 1000
            log = (folder / "run.log").read_bytes()[log_offset:]
            count = log.count(b"DIRECT destination belongs to the active fake-IP pool")
            assert count == 1, log
            rows["restart-native-tproxy-stale"]["terminalDirectErrors"] = count
        new_ip = query("origin.fixture.test")
        assert old_ip == new_ip
        test("native-tproxy-valid-mapping", lambda: tcp(old_ip, transparent=True), "origin", real_syn=1)
    cfg = config(old_ip)
    cfg["sniffer"]["override-destination"] = True
    with core(binary, folder, cfg):
        test("native-tproxy-explicit-override", lambda: tcp(old_ip, transparent=True), "origin", real_syn=1)
    if not parent:
        cfg = config()
        cfg["dns"]["fake-ip-range"] = "198.19.0.1/16"
        with core(binary, folder, cfg):
            lab.pools = tuple(map(ipaddress.ip_network, ("198.19.0.0/16", V6_POOL)))
            test("custom-pool-current", lambda: tcp(OTHER), "")
            test("custom-pool-former-range", lambda: tcp(SYNTHETIC), "origin", real_syn=1)
        cfg["dns"]["enhanced-mode"] = "redir-host"
        with core(binary, folder, cfg):
            lab.pools = ()
            test("fake-ip-disabled", lambda: tcp(OTHER), "origin", real_syn=1)
    version = subprocess.check_output([str(binary), "-v"], text=True).splitlines()[0]
    return {"version": version, "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(), "cases": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("parent", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("receipt", type=Path)
    args = parser.parse_args()
    if socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("requires a fresh unshare -n namespace containing only lo")
    for command in (["link", "set", "lo", "up"], ["route", "add", "local", POOL, "dev", "lo"],
                    ["addr", "add", SYNTHETIC + "/32", "dev", "lo"],
                    ["addr", "add", OTHER + "/32", "dev", "lo"],
                    ["-6", "addr", "add", V6_SYNTHETIC + "/128", "dev", "lo", "nodad"],
                    ["-6", "route", "add", "local", V6_POOL, "dev", "lo"]):
        subprocess.run(["ip", *command], check=True)
    lab = Lab()
    result = {"capture": "isolated Linux loopback AF_PACKET, inbound copies, client origin excluded",
              "inputs": "local synthetic DNS, TLS ClientHello, echo origins, SOCKS5 proxy and native TPROXY",
              "fixture": "tests/test_world_direct_fakeip.py",
              "upstreamTLSHandshake": False, "physicalRouter": False,
              "udpDropObservationWindowMs": 500, "unitOnlyCases": []}
    for label, binary in (("parent", args.parent), ("candidate", args.candidate)):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            executable = folder / "mihomo"
            shutil.copyfile(binary, executable)
            executable.chmod(0o755)
            result[label] = check_version(lab, executable, label == "parent", folder)
    args.receipt.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
