"""Guest-side integration test. All addresses, certificates and traffic belong to the fixture."""
import asyncio
from collections import Counter
from contextlib import ExitStack, closing
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import time


PY = sys.executable
SCRIPT = str(Path(__file__).resolve())
EVENTS = Path("/tmp/path-events")
FRONTS = ("10.73.2.10", "10.73.2.11")
EXITS = ("10.73.2.12", "10.73.2.14")
ORIGIN = "10.73.2.13"
ORIGIN6 = "fd73:2::13"
ORIGIN_PORT = 9403
DESKTOP_SITE = "10.73.2.16"
DESKTOP_SITE_PORT = 9406
EXIT_PORT = 9402
FRONT_PORT = 9401
SOCKET = "/tmp/wctl/control.sock"
SERVICE = Path("/elysium-world").exists()


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def topology():
    assert os.getppid() == 1 and Path("/openwrt.ext4").is_file()
    assert os.listdir("/sys/class/net") == ["lo"], "fixture requires a guest with no external interface"
    for ns, local, remote, net in (("client", "lan0", "client0", 1), ("peer", "wan0", "peer0", 2)):
        run("ip", "netns", "add", ns)
        run("ip", "link", "add", local, "type", "veth", "peer", "name", remote)
        run("ip", "link", "set", remote, "netns", ns)
        run("ip", "address", "add", f"10.73.{net}.1/24", "dev", local)
        run("ip", "-6", "address", "add", f"fd73:{net}::1/64", "dev", local, "nodad")
        run("ip", "link", "set", local, "up")
        for name in ("lo", remote):
            run("ip", "-n", ns, "link", "set", name, "up")
        run("ip", "-n", ns, "address", "add", f"10.73.{net}.2/24", "dev", remote)
        run("ip", "-n", ns, "-6", "address", "add", f"fd73:{net}::2/64", "dev", remote, "nodad")
        run("ip", "-n", ns, "route", "add", "default", "via", f"10.73.{net}.1")
        run("ip", "-n", ns, "-6", "route", "add", "default", "via", f"fd73:{net}::1")
    for last in (10, 11, 12, 13, 14, 16):
        run("ip", "-n", "peer", "address", "add", f"10.73.2.{last}/32", "dev", "peer0")
        run("ip", "-n", "peer", "-6", "address", "add", f"fd73:2::{last}/128", "dev", "peer0", "nodad")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
    Path("/proc/sys/net/ipv6/conf/all/forwarding").write_text("1")
    run("nft", "--version")


def guard(action):
    run("sh", "/transparent.sh", action, "lan0", "18101")


def arm_wire_counters():
    # Legitimate front→exit and exit→origin TCP are local inside the peer namespace.
    # Any direct SYN, including one that never completes TCP, arrives over peer0.
    rules = f"""table inet witness {{
        chain ingress {{
            type filter hook prerouting priority -300; policy accept;
            iifname "peer0" ip daddr {{ {EXITS[0]}, {EXITS[1]} }} tcp dport {EXIT_PORT} tcp flags & (syn | ack) == syn counter comment "exit"
            iifname "peer0" ip daddr {ORIGIN} tcp dport {ORIGIN_PORT} tcp flags & (syn | ack) == syn counter comment "origin4"
            iifname "peer0" ip6 daddr {ORIGIN6} tcp dport {ORIGIN_PORT} tcp flags & (syn | ack) == syn counter comment "origin6"
            iifname "peer0" udp dport 443 counter comment "udp443"
        }}
    }}"""
    run("ip", "netns", "exec", "peer", "nft", "-f", "-", input=rules.encode())


def wire_counts():
    result = run("ip", "netns", "exec", "peer", "nft", "list", "chain", "inet", "witness", "ingress",
                 text=True, capture_output=True)
    return {name: int(count) for count, name in re.findall(r'counter packets (\d+) bytes \d+ comment "(\w+)"', result.stdout)}


def event(role, addr, src):
    # One append write per event so multiple independent servers never interleave records.
    with EVENTS.open("ab", buffering=0) as output:
        output.write((json.dumps([role, addr, src]) + "\n").encode())


async def target(reader, kind):
    if kind == 3:
        host = (await reader.readexactly((await reader.readexactly(1))[0])).decode()
    else:
        host = str(ipaddress.ip_address(await reader.readexactly({1: 4, 4: 16}[kind])))
    return host, int.from_bytes(await reader.readexactly(2), "big")


async def relay(reader, writer):
    try:
        while block := await reader.read(16_384):
            writer.write(block)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    except (ConnectionError, ssl.SSLError):
        pass


async def serve(role, addr):
    tls = None
    if role == "front":
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain("/server.pem", "/server.key")

    async def handle(reader, writer):
        event(role, addr, writer.get_extra_info("peername")[0])
        upstream = None
        try:
            if role == "subscriptions":
                method, path, _ = (await reader.readline()).decode("ascii").split()
                await reader.readuntil(b"\r\n\r\n")
                assert method == "GET" and path in ("/B.yaml", "/airport")
                event("get", path, writer.get_extra_info("peername")[0])
                gate = Path("/tmp/hold-provider")
                if path == "/airport" and gate.exists():
                    Path("/tmp/provider-waiting").touch()
                    while gate.exists():
                        await asyncio.sleep(0.02)
                file = Path("/tmp") / path[1:]
                payload = file.read_bytes() if file.is_file() else b""
                code = "200 OK" if payload else "503 Service Unavailable"
                writer.write(f"HTTP/1.1 {code}\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode() + payload)
                await writer.drain()
                return
            if role == "origin":
                while block := await reader.readline():
                    writer.write(b"origin " + block)
                    await writer.drain()
                return
            if role == "desktop-site":
                assert (await reader.readline()).split()[:2] == [b"GET", b"/fixture"]
                await reader.readuntil(b"\r\n\r\n")
                Path("/tmp/desktop-page-inflight").touch()
                while not Path("/tmp/release-desktop-page").exists():
                    await asyncio.sleep(0.01)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\ndesktop-ok")
                await writer.drain()
                return
            if role == "front":
                auth = hashlib.sha224(b"fixture-front").hexdigest().encode()
                assert await reader.readexactly(59) == auth + b"\r\n\x01"
                host, port = await target(reader, (await reader.readexactly(1))[0])
                assert await reader.readexactly(2) == b"\r\n"
                assert ((host in EXITS and port == EXIT_PORT)
                        or (addr == FRONTS[1] and (host, port) == (DESKTOP_SITE, DESKTOP_SITE_PORT)))
            else:
                version, count = await reader.readexactly(2)
                assert version == 5 and 2 in await reader.readexactly(count)
                writer.write(b"\x05\x02")
                version, n = await reader.readexactly(2)
                username = await reader.readexactly(n)
                password = await reader.readexactly((await reader.readexactly(1))[0])
                assert (version, username, password) == (1, b"user", b"fixture-exit")
                writer.write(b"\x01\0")
                version, cmd, zero, kind = await reader.readexactly(4)
                assert (version, cmd, zero) == (5, 1, 0)
                host, port = await target(reader, kind)
                if host not in (ORIGIN, ORIGIN6) or port != ORIGIN_PORT:
                    writer.write(b"\x05\x02\0\x01\0\0\0\0\0\0")
                    await writer.drain()
                    return
            source = addr if ":" not in host else "fd73:2::" + addr.split(".")[-1]
            incoming, upstream = await asyncio.open_connection(host, port, local_addr=(source, 0))
            if role == "exit":
                writer.write(b"\x05\0\0\x01\0\0\0\0\0\0")
            await asyncio.gather(relay(reader, upstream), relay(incoming, writer))
        except (ConnectionError, asyncio.IncompleteReadError, ssl.SSLError):
            pass
        finally:
            if upstream:
                upstream.close()
            writer.close()

    class UDPOrigin(asyncio.DatagramProtocol):
        def datagram_received(self, data, peer):
            event("udp", addr, peer[0])

    port = {"front": FRONT_PORT, "exit": EXIT_PORT, "origin": ORIGIN_PORT,
            "subscriptions": 9404, "desktop-site": DESKTOP_SITE_PORT}[role]
    async with await asyncio.start_server(handle, addr, port, ssl=tls) as server:
        if role == "origin":
            await asyncio.get_running_loop().create_datagram_endpoint(UDPOrigin, local_addr=(addr, 443))
        Path(f"/tmp/up-{addr}").touch()
        await server.serve_forever()


def probe(host, count=1):
    for i in range(count):
        with socket.create_connection((host, ORIGIN_PORT), timeout=1.5) as sock:
            message = f"{i} {time.monotonic_ns()}\n".encode()
            sock.sendall(message)
            assert sock.makefile("rb").readline() == b"origin " + message
        if count > 1:
            if i == 0:
                Path("/tmp/wave-started").touch()
            time.sleep(0.025)


def hold_connection():
    with socket.create_connection((ORIGIN, ORIGIN_PORT), timeout=8) as sock, sock.makefile("rb") as reader:
        for token in (b"before\n", b"after\n"):
            sock.sendall(token)
            assert reader.readline() == b"origin " + token
            if token == b"before\n":
                Path("/tmp/held-open").touch()
                wait_for(Path("/tmp/finish-held").exists, "control operations exceeded held-stream budget")


def probe_special(mode, host):
    if mode == "direct-exit":
        with socket.create_connection((host, EXIT_PORT), timeout=2):
            return
    with closing(socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM)) as s:
        s.sendto(b"QUIC guard canary", (host, 443))


def desktop_handshake(client):
    context = ssl.create_default_context(cafile="/ca.pem")
    with socket.create_connection((FRONTS[1], FRONT_PORT), timeout=2, source_address=(client, 0)) as raw:
        with context.wrap_socket(raw, server_hostname="localhost") as tls:
            assert tls.getpeercert()


def desktop_page():
    with socket.create_connection(("127.0.0.1", 18180), timeout=7) as client:
        authority = f"{DESKTOP_SITE}:{DESKTOP_SITE_PORT}"
        client.sendall(f"GET http://{authority}/fixture HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n".encode())
        with client.makefile("rb") as reader:
            assert reader.readline().startswith(b"HTTP/1.1 200 ")
            while reader.readline() not in (b"\r\n", b""):
                pass
            assert reader.read(10) == b"desktop-ok"


def records():
    return [json.loads(line) for line in EVENTS.read_text().splitlines()]


def wait_for(condition, label):
    start = time.monotonic()
    while not condition():
        if time.monotonic() - start > 9:
            raise RuntimeError(label)
        time.sleep(0.05)


def kill(child):
    if child.poll() is None:
        child.kill()
        child.wait(timeout=4)


def client_args(*args):
    return ("ip", "netns", "exec", "client", PY, SCRIPT, *args)


def control_args(*args):
    cli = ["/elysium-world", "core-lab"] if SERVICE else ["/world-core"]
    return [*cli, "ctl", SOCKET, *args]


def ctl(*args, ok=True):
    result = subprocess.run(control_args(*args), text=True, capture_output=True, timeout=10)
    if (result.returncode == 0) != ok:
        raise RuntimeError(f"ctl {args}: code {result.returncode}, {result.stdout!r}, {result.stderr!r}")
    return result.stdout.strip()


def write_profiles():
    # JSON documents are also valid Clash YAML. Inline PEM trusts only this generated CA.
    fronts = [dict(name=f"Front{i+1}", type="trojan", server=addr, port=FRONT_PORT, sni="localhost",
                   password="fixture-front", **{"ca-str": Path("/ca.pem").read_text()}) for i, addr in enumerate(FRONTS)]
    Path("/tmp/airport").write_text(json.dumps({"proxies": fronts}))
    for label, addr in zip(("A", "B"), EXITS):
        exit_node = {"name": "Exit", "type": "socks5", "server": addr, "port": EXIT_PORT,
                     "username": "user", "password": "fixture-exit", "dialer-proxy": "Dialer"}
        profile = {"proxies": [exit_node],
                   "proxy-providers": {"airport": {"type": "http", "url": "http://10.73.2.2:9404/airport"}},
                   "proxy-groups": [{"name": "Fronts", "type": "select", "use": ["airport"]},
                                    {"name": "Dialer", "type": "select", "proxies": ["Fronts", "DIRECT"]},
                                    {"name": "Out", "type": "select", "proxies": ["Exit"]}],
                   "rules": ["MATCH,Out"]}
        if label == "A":
            profile["elysium-desktop-fronts"] = [{
                "client": "10.73.1.2", "node": "Front2", "server": FRONTS[1],
                "port": FRONT_PORT, "type": "trojan",
            }]
        Path(f"/tmp/{label}.yaml").write_text(json.dumps(profile))
    profile["proxies"][-1]["dialer-proxy"] = "Missing"
    Path("/tmp/bad.yaml").write_text(json.dumps(profile))
    Path("/tmp/wctl").mkdir(mode=0o700)
    Path("/tmp/bootstrap.json").write_text(json.dumps({
        "listen": "127.0.0.1:18100", "transparent_listen": ["127.0.0.1:18101", "[::1]:18101"],
        "control_socket": SOCKET, "connect_timeout_ms": 1500, "switch_probe": f"{ORIGIN}:{ORIGIN_PORT}",
        "profiles": {"A": "/tmp/A.yaml", "B": "http://10.73.2.2:9404/B.yaml", "bad": "/tmp/bad.yaml"},
        "active": "A"}))


def configuration_state():
    state = json.loads(ctl("status"))
    # Live counters must advance while the pending provider and household traffic run.
    state.pop("diagnostics", None)
    return state


def observe_path(front, landing, host=ORIGIN):
    offset = len(records())
    run(*client_args("probe", host))
    window = records()[offset:]
    origin_source = landing if host == ORIGIN else "fd73:2::" + landing.split(".")[-1]
    assert ["exit", landing, front] in window and ["origin", host, origin_source] in window, window


def check_closed(host):
    code = subprocess.run(client_args("probe", host), capture_output=True, timeout=5).returncode
    assert code != 0, "protected destination unexpectedly returned application payload"


def regression(stack):
    def start(*args):
        child = subprocess.Popen(args)
        stack.callback(kill, child)
        return child

    processes = {}
    for role, addresses in (("front", FRONTS), ("exit", EXITS), ("origin", (ORIGIN, ORIGIN6)),
                            ("subscriptions", ("10.73.2.2",))):
        for addr in addresses:
            processes[addr] = start("ip", "netns", "exec", "peer", PY, SCRIPT, "serve", role, addr)
    for addr in processes:
        wait_for(Path(f"/tmp/up-{addr}").exists, f"{addr} listener unavailable")
    arm_wire_counters()
    for addr, source in ((ORIGIN, "10.73.1.2"), (ORIGIN6, "fd73:1::2")):
        run(*client_args("probe", addr))
        run(*client_args("udp", addr))
        wait_for(lambda: ["udp", addr, source] in records(), "UDP control did not reach target")
        assert ["origin", addr, source] in records()
    for addr in EXITS:
        run(*client_args("direct-exit", addr))
        assert ["exit", addr, "10.73.1.2"] in records()
    baseline = wire_counts()
    assert baseline["exit"] >= 2 and baseline["udp443"] >= 2 and baseline["origin4"] >= 1 and baseline["origin6"] >= 1, baseline
    print("PASS positive controls: direct IPv4/IPv6 target, direct TCP to both exits, UDP/443 both families")
    if not Path("/world-core").exists():
        guard("start")
        for addr in (ORIGIN, ORIGIN6):
            check_closed(addr)
        assert wire_counts() == baseline
        guard("stop")
        print("PASS isolated topology, real nft TPROXY, forwarding guarded without core")
        return
    offset = len(records())
    write_profiles()
    core = (start("/elysium-world", "core-lab", "run", "/tmp/bootstrap.json") if SERVICE
            else start("/world-core", "/tmp/bootstrap.json"))
    wait_for(lambda: Path(SOCKET).exists() or core.poll() is not None, "core startup timeout")
    assert core.poll() is None, "core did not accept profile"
    assert json.loads(ctl("status"))["active"] == "A"
    guard("start")
    guard("start")
    run("ip", "-n", "client", "address", "add", "10.73.1.3/32", "dev", "client0")
    start_at = len(records())
    run(*client_args("desktop", "10.73.1.2"))
    wait_for(lambda: any(r[:2] == ["front", FRONTS[1]] for r in records()[start_at:]), "granted desktop missed its front")
    assert all(r[0] not in ("exit", "origin") for r in records()[start_at:]), "desktop reached the household chain"
    denied = subprocess.run(client_args("desktop", "10.73.1.3"), capture_output=True, timeout=5)
    assert denied.returncode != 0, "different source used the desktop exception"
    print("PASS rule mode desktop TLS reached only its granted front; other source kept household policy")
    if Path("/desktop-mihomo").exists():
        run("/desktop-mihomo", "-v")
        start("ip", "netns", "exec", "peer", PY, SCRIPT, "serve", "desktop-site", DESKTOP_SITE)
        wait_for(Path(f"/tmp/up-{DESKTOP_SITE}").exists, "desktop website unavailable")
        directory = Path("/tmp/desktop-mihomo")
        directory.mkdir()
        node = json.loads(Path("/tmp/airport").read_text())["proxies"][1]
        config = directory / "config.yaml"
        # This spelling is Mihomo's RawTLS field name for additional trusted PEMs.
        config.write_text(json.dumps({"mixed-port": 18180, "mode": "rule", "proxies": [node],
                                     "tls": {"custom-certifactes": [Path("/ca.pem").read_text()]},
                                     "rules": ["MATCH,Front2"]}))
        desktop_core = start("ip", "netns", "exec", "client", "/desktop-mihomo", "-d", str(directory), "-f", str(config))
        def listening():
            assert desktop_core.poll() is None, "desktop core exited"
            with open(f"/proc/{desktop_core.pid}/net/tcp", encoding="ascii") as sockets:
                return any(line.split()[1].endswith(":4704") and line.split()[3] == "0A" for line in sockets if ":" in line)
        wait_for(listening, "desktop Mihomo proxy did not start")
        start_at = len(records())
        page = start(*client_args("desktop-page"))
        wait_for(Path("/tmp/desktop-page-inflight").exists, "desktop page did not reach its origin")
        assert ["desktop-site", DESKTOP_SITE, FRONTS[1]] in records()[start_at:]
        assert not any(row[0] == "exit" for row in records()[start_at:])
        observe_path(FRONTS[0], EXITS[0])
        Path("/tmp/release-desktop-page").touch()
        assert page.wait(timeout=4) == 0
        assert json.loads(ctl("status"))["mode"] == "rule"
        print("PASS desktop Mihomo fetched HTTP page via its own Trojan; native household traffic simultaneously used Front1 -> Exit in rule mode")
    observe_path(FRONTS[0], EXITS[0])
    observe_path(FRONTS[0], EXITS[0], ORIGIN6)
    run("ip", "-4", "rule", "del", "pref", "11011", "iif", "lan0",
        "fwmark", "0x40000000/0x40000000", "lookup", "11011")
    check_closed(ORIGIN)
    observe_path(FRONTS[0], EXITS[0], ORIGIN6)
    guard("start")
    observe_path(FRONTS[0], EXITS[0])
    print("PASS missing IPv4 policy rule failed closed, IPv6 still proxied, repeated start restored IPv4")
    ctl("select", "Dialer", "DIRECT", ok=False)
    observe_path(FRONTS[0], EXITS[0])
    for addr in (ORIGIN, ORIGIN6):
        run(*client_args("udp", addr))
    held = start(*client_args("hold"))
    wait_for(Path("/tmp/held-open").exists, "held-stream connection failed")
    ctl("select", "Fronts", "Front2")
    observe_path(FRONTS[1], EXITS[0])
    ctl("apply", "B")
    # Selection may be per-profile. Pin the test's intended outbound and prove the new exit at the target.
    ctl("select", "Fronts", "Front1")
    observe_path(FRONTS[0], EXITS[1])
    Path("/tmp/finish-held").touch()
    assert held.wait(timeout=3) == 0, "established connection lost during node and profile changes"
    before = len(records())
    before_state = configuration_state()
    gate = Path("/tmp/hold-provider")
    gate.touch()
    pending = start(*control_args("refresh"))
    wait_for(Path("/tmp/provider-waiting").exists, "remote node list was not requested")
    observe_path(FRONTS[0], EXITS[1])
    assert pending.poll() is None, "refresh unexpectedly completed before provider response"
    gate.unlink()
    assert pending.wait(timeout=5) == 0
    assert configuration_state() == before_state
    requests = [path for role, path, _ in records()[before:] if role == "get"]
    assert requests == ["/B.yaml", "/airport"], requests
    airport = Path("/tmp/airport")
    saved = airport.read_bytes()
    airport.write_bytes(b"")
    ctl("refresh", ok=False)
    assert configuration_state() == before_state
    observe_path(FRONTS[0], EXITS[1])
    airport.write_bytes(saved)
    print("PASS remote subscription + provider both refreshed, unchanged generation and provider HTTP 503 rollback")
    ctl("apply", "bad", ok=False)
    observe_path(FRONTS[0], EXITS[1])
    print("PASS transparent IPv4/IPv6; front selection DIRECT rejected; held stream survived Front1->Front2 and A->B; bad config retained B")
    wave = start(*client_args("probe", ORIGIN, "45"))
    wait_for(Path("/tmp/wave-started").exists, "concurrent client did not begin")
    for n in range(6):
        ctl("select", "Fronts", f"Front{n % 2 + 1}")
        ctl("apply", "A" if n % 2 else "B")
    assert wave.wait(timeout=25) == 0, "client lost a stream during healthy route changes"
    ctl("apply", "A")
    ctl("select", "Fronts", "Front1")
    kill(processes[FRONTS[1]])
    ctl("select", "Fronts", "Front2", ok=False)
    observe_path(FRONTS[0], EXITS[0])
    kill(processes[FRONTS[0]])
    for addr in (ORIGIN, ORIGIN6):
        check_closed(addr)
    ctl("apply", "B", ok=False)
    marker = Path(f"/tmp/up-{FRONTS[0]}")
    marker.unlink()
    start("ip", "netns", "exec", "peer", PY, SCRIPT, "serve", "front", FRONTS[0])
    wait_for(marker.exists, "selected front failed to recover")
    observe_path(FRONTS[0], EXITS[0])
    kill(core)
    for addr in (ORIGIN, ORIGIN6):
        check_closed(addr)
    window = records()[offset:]
    valid_origins = set(EXITS) | {"fd73:2::12", "fd73:2::14"}
    leaks = [e for e in window if (e[0] == "exit" and e[2] not in FRONTS)
             or (e[0] == "origin" and e[2] not in valid_origins) or e[0] == "udp"]
    assert not leaks, leaks
    wire = {key: value - baseline[key] for key, value in wire_counts().items()}
    assert wire and not any(wire.values()), wire
    print("PASS 45 TCP requests across live node/profile changes; offline candidate rejected; "
          "selected front recovered without reselecting; front down and core killed both failed closed on IPv4/IPv6")
    print("Protected-window accepted connections:", dict(Counter(role for role, _, _ in window)),
          "direct exits/targets and forwarded UDP/443:", len(leaks))
    print("Protected-window wire counter increments:", wire)
    guard("stop")
    for addr in (ORIGIN, ORIGIN6):
        run(*client_args("probe", addr))
    print("PASS post-stop controls: both direct target paths reachable again")


if __name__ == "__main__":
    mode, *params = sys.argv[1:]
    if mode == "serve":
        asyncio.run(serve(*params))
    elif mode == "probe":
        probe(params[0], int(params[1]) if len(params) > 1 else 1)
    elif mode == "hold":
        hold_connection()
    elif mode == "desktop":
        desktop_handshake(params[0])
    elif mode == "desktop-page":
        desktop_page()
    elif mode in ("udp", "direct-exit"):
        probe_special(mode, params[0])
    elif mode == "run":
        topology()
        with ExitStack() as stack:
            regression(stack)
    else:
        raise ValueError(mode)
