"""Dual-stack LAN DNS capture and UDP route cutover on an entirely private virtual network."""
import asyncio
from contextlib import ExitStack
import errno
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import sys
import time

import lab


LAN = ("10.73.1.1", "fd73:1::1")
OTHER_LAN = ("10.73.3.1", "fd73:3::1")
RESOLVERS = (lab.ORIGIN, lab.ORIGIN6)
DOMESTIC = ("10.73.2.15", "fd73:2::15")
DOMESTIC_PORT = 9445
NAMES = ("v4.world.test", "v6.world.test")
DNS_PORT = 18153
RELAY_PORT = 9520
PREFIXES = tuple(map(ipaddress.ip_network, ("198.18.0.0/15", "fdfe:dcba:9876::/96")))
DECOYS = ("192.0.2.33", "2001:db8::33")
QUIC_BUDGET_MS = 800


def family(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


def answer(request):
    version = request[-4:-2] == b"\0\x1c"
    addr = ipaddress.ip_address(DECOYS[version]).packed
    return (request[:2] + bytes.fromhex("81800001000100000000") + request[12:]
            + b"\xc0\x0c" + request[-4:] + struct.pack("!IH", 30, len(addr)) + addr)


class Packets(asyncio.DatagramProtocol):
    def __init__(self, handler):
        self.handler = handler

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        self.handler(self.transport, data, peer)


async def servers(kind):
    loop = asyncio.get_running_loop()
    services = []
    async def dns_stream(reader, writer):
        try:
            size = int.from_bytes(await reader.readexactly(2), "big")
            reply = answer(await reader.readexactly(size))
            lab.event(kind, "tcp", writer.get_extra_info("peername")[0])
            writer.write(struct.pack("!H", len(reply)) + reply)
            await writer.drain()
        finally:
            writer.close()
    def dns_datagram(transport, data, peer):
        lab.event(kind, "udp", peer[0])
        transport.sendto(answer(data), peer)
    if kind == "echo":
        async def stream(reader, writer):
            writer.write(await reader.readexactly(1))
            await writer.drain()
            writer.close()
        services.append(await asyncio.start_server(stream, RESOLVERS[0], 19643))
    elif kind in ("rogue", "resolver", "localdns", "otherdns"):
        hosts, port = {"rogue": (LAN, DNS_PORT), "resolver": (RESOLVERS, 53),
                       "otherdns": (OTHER_LAN, 53),
                       "localdns": (("127.0.0.1",), 18553)}[kind]
        for addr in hosts:
            services.append(await asyncio.start_server(dns_stream, addr, port))
            services.append(await loop.create_datagram_endpoint(lambda: Packets(dns_datagram), local_addr=(addr, port)))
    else:
        for addr in DOMESTIC:
            def direct_echo(tr, data, peer, origin=addr):
                lab.event("domestic", origin, peer[0])
                tr.sendto(data, peer)
            services.append(await loop.create_datagram_endpoint(lambda: Packets(direct_echo), local_addr=(addr, DOMESTIC_PORT)))
        for addr in RESOLVERS:
            def echo(tr, data, peer, origin=addr):
                lab.event("origin", origin, peer[0])
                if not Path("/tmp/origin-silent").exists():
                    tr.sendto(data, peer)
            services.append(await loop.create_datagram_endpoint(lambda: Packets(echo), local_addr=(addr, 443)))
        for addr in lab.EXITS:
            async def control(reader, writer, exit_addr=addr):
                try:
                    assert await reader.readexactly(3) == b"\5\1\0"
                    writer.write(b"\5\0")
                    assert await reader.readexactly(10) == bytes.fromhex("05030001000000000000")
                    lab.event("assoc", exit_addr, writer.get_extra_info("peername")[0])
                    writer.write(bytes.fromhex("05000001") + socket.inet_aton(exit_addr)
                                 + RELAY_PORT.to_bytes(2, "big"))
                    await writer.drain()
                    await reader.read(1)
                except (ConnectionError, asyncio.IncompleteReadError):
                    pass
                finally:
                    writer.close()
            services.append(await asyncio.start_server(control, addr, lab.EXIT_PORT))
            async def forward(tr, data, peer, exit_addr):
                assert data[:4] == b"\0\0\0\3"
                end = 5 + data[4]
                name = data[5:end].decode()
                assert name in NAMES and data[end:end+2] == b"\1\xbb"
                version = NAMES.index(name)
                real = RESOLVERS[version]
                source = ("fd73:2::" + exit_addr.split(".")[-1]) if version else exit_addr
                lab.event("relay", name + "/" + exit_addr, peer[0])
                with socket.socket(family(real), socket.SOCK_DGRAM) as sock:
                    sock.setblocking(False)
                    sock.bind((source, 0))
                    await loop.sock_sendto(sock, data[end+2:], (real, 443))
                    try:
                        reply, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 4096), 1)
                    except asyncio.TimeoutError:
                        return
                tr.sendto(b"\0\0\0" + bytes([4 if version else 1]) + ipaddress.ip_address(real).packed
                          + b"\1\xbb" + reply, peer)
            def dispatch(tr, data, peer, exit_addr=addr):
                if data == b"direct-canary":
                    tr.sendto(data, peer)
                else:
                    asyncio.create_task(forward(tr, data, peer, exit_addr))
            services.append(await loop.create_datagram_endpoint(lambda: Packets(dispatch), local_addr=(addr, RELAY_PORT)))
    Path("/tmp/" + kind + "-ready").touch()
    await asyncio.Future()


def dns_client(server, port, name, tcp, source_port=None):
    size = 16 if name == NAMES[1] else 4
    query = (bytes.fromhex("123401000001000000000000")
             + b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
             + bytes([0, 0, 28 if size == 16 else 1, 0, 1]))
    with socket.socket(family(server), socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        if source_port:
            sock.bind(("::" if ":" in server else "0.0.0.0", source_port))
        if "%" in server:
            addr, interface = server.split("%")
            sock.connect((addr, port, 0, socket.if_nametoindex(interface)))
        else:
            sock.connect((server, port))
        if tcp:
            sock.sendall(struct.pack("!H", len(query)) + query)
            with sock.makefile("rb") as reader:
                reply = reader.read(int.from_bytes(reader.read(2), "big"))
        else:
            sock.send(query)
            reply = sock.recv(2048)
        assert reply[:2] == query[:2] and reply[6:8] == b"\0\1", reply
        return str(ipaddress.ip_address(reply[-size:]))


def udp_client(addr, port=443):
    with socket.socket(family(addr), socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.bind(("::" if ":" in addr else "0.0.0.0", 39817))
        sock.connect((addr, port))
        packet = b"world-udp-" + str(time.monotonic_ns()).encode() if port == 443 else b"direct-canary"
        sock.send(packet)
        assert sock.recv(256) == packet


def feedback_probe(addr, case):
    """Linux extended error queue reports the quoted UDP bytes and actual ICMP type/code."""
    v6 = family(addr) == socket.AF_INET6
    level = socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP
    option = 25 if v6 else 11  # Linux IPV6_RECVERR / IP_RECVERR
    payload = (bytes(1200) if case == "ordinary" else Path("/quic-v1.initial").read_bytes())
    port = 8443 if case == "other-port" else 443
    with socket.socket(family(addr), socket.SOCK_DGRAM) as sock:
        sock.setsockopt(level, option, 1)
        sock.connect((addr, port))
        poll = select.poll()
        poll.register(sock, select.POLLERR | select.POLLIN)
        start_at = time.monotonic_ns()
        sock.send(payload)
        events = poll.poll(QUIC_BUDGET_MS * 2)
        elapsed = round((time.monotonic_ns() - start_at) / 1e6, 2)
        if case in ("ordinary", "other-port"):
            assert not events, ("unexpected ICMP or UDP reply", addr, events)
            return {"ms": elapsed, "icmp": None}
        assert events and events[0][1] & select.POLLERR, (addr, case, elapsed, events)
        body, ancillary, flags, original = sock.recvmsg(128, 256, socket.MSG_ERRQUEUE)
        error, = [data for kind, opt, data in ancillary if (kind, opt) == (level, option)]
        number, origin, itype, code = struct.unpack_from("=IBBB", error)
        expected = (3, 1, 4) if v6 else (2, 3, 3)
        assert number == errno.ECONNREFUSED and (origin, itype, code) == expected, error
        offender = socket.inet_ntop(family(addr), error[24:40] if v6 else error[20:24])
        assert offender == LAN[int(v6)] and original[:2] == (addr, 443), (offender, original)
        assert flags & socket.MSG_ERRQUEUE and len(body) >= 16 and payload.startswith(body), body
        if case in ("disabled", "unmapped", "ambiguous"):
            assert elapsed < QUIC_BUDGET_MS / 2, elapsed
        elif case == "silent":
            assert QUIC_BUDGET_MS - 15 <= elapsed < QUIC_BUDGET_MS * 2, elapsed
        return {"ms": elapsed, "icmp": [itype, code], "quoted": len(body), "sender": offender}


def config():
    front_pair = Path("/front-pair").read_text()
    uuid = "743597fe-9506-45a4-9811-87cacb912a91"
    fronts = [dict(name=f"Front{i+1}", type="trojan", server=addr, port=lab.FRONT_PORT, sni="localhost",
                   udp=True, password="fixture", **{"ca-str": Path("/ca.pem").read_text()})
              for i, addr in enumerate(lab.FRONTS)]
    if front_pair == "vless":
        for i, front in enumerate(fronts):
            del front["password"]
            front.update(type="vless", tls=True, uuid=uuid, network="ws" if i else "tcp")
            if i:
                front["ws-opts"] = {"path": "/fixture", "headers": {"Host": "world.test"}}
    elif front_pair == "hy2-anytls":
        fronts[0]["type"] = "hysteria2"
        fronts[1].update(type="anytls", alpn=["h2"], **{"min-idle-session":0,
                         "idle-session-check-interval":30, "idle-session-timeout":30})
    for name, addr in (("A", lab.EXITS[0]), ("B", lab.EXITS[1]), ("NoUDP", lab.EXITS[0])):
        exit_node = dict(type="socks5", name="Exit", server=addr, port=lab.EXIT_PORT, udp=name != "NoUDP",
                         **{"dialer-proxy": "Fronts"})
        profile = {"proxies": [*fronts, exit_node],
                   "proxy-groups": [{"name": group, "type": "select", "proxies": ["Front1", "Front2"]}
                                    for group in ("Fronts", "Spare")]
                                   + [{"name": "Domestic", "type": "select", "proxies": ["DIRECT", "REJECT"]}],
                   "rules": ["PROCESS-NAME,router-only-fixture,REJECT",
                             f"IP-CIDR,{DOMESTIC[0]}/32,Domestic,no-resolve",
                             f"IP-CIDR6,{DOMESTIC[1]}/128,Domestic,no-resolve",
                             *(f"DOMAIN,{host},Exit" for host in NAMES), "MATCH,REJECT"]}
        Path(f"/tmp/{name}.yaml").write_text(json.dumps(profile))
    Path("/tmp/wctl").mkdir(mode=0o700)
    profiles={name: f"/tmp/{name}.yaml" for name in ("A", "B", "NoUDP")}
    import udp_policy
    udp_policy.register(profiles)
    if front_pair == "hy2-anytls":
        for name, alpn in (("ShortIdle","h2"), ("WrongAlpn","h3")):
            front = dict(fronts[1], alpn=[alpn], **{"idle-session-check-interval":6, "idle-session-timeout":6})
            doc = {"proxies":[front], "rules":["MATCH,Front2"]}
            profiles[name] = f"/tmp/{name}.yaml"
            Path(profiles[name]).write_text(json.dumps(doc))
    Path("/tmp/config.json").write_text(json.dumps(dict(
        listen="127.0.0.1:18100", transparent_listen=["127.0.0.1:18101", "[::1]:18101"],
        transparent_udp=True, dns_listen=[f"{LAN[0]}:{DNS_PORT}", f"[{LAN[1]}]:{DNS_PORT}"],
        control_socket=lab.SOCKET, connect_timeout_ms=1500, quic_initial_timeout_ms=QUIC_BUDGET_MS, active="A",
        profiles=profiles)))
    for i, addr in enumerate(lab.FRONTS):
        profile = {"inbounds": [{"type": "trojan", "listen": addr, "listen_port": lab.FRONT_PORT,
                    "users": [{"name": "fixture", "password": "fixture"}],
                    "tls": {"enabled": True, "certificate_path": "/server.pem", "key_path": "/server.key"}}],
                   "outbounds": [{"type": "direct", "tag": "front", "inet4_bind_address": addr}],
                   "route": {"final": "front"}}
        if front_pair == "vless":
            inbound = profile["inbounds"][0]
            inbound.update(type="vless", users=[{"name":"fixture", "uuid":uuid}])
            if i:
                inbound["transport"] = {"type":"ws", "path":"/fixture", "headers":{"Host":"world.test"}}
        elif front_pair == "hy2-anytls":
            profile["inbounds"][0]["type"] = "anytls" if i else "hysteria2"
            if i:
                profile["inbounds"][0]["tls"]["alpn"] = ["h2"]
        Path(f"/tmp/front{i}.json").write_text(json.dumps(profile))


def start(stack, ns, *args):
    child = subprocess.Popen((["ip", "netns", "exec", ns] if ns else []) + list(args))
    stack.callback(lab.kill, child)
    return child


def client(*args, should_pass=True, namespace="client"):
    p = subprocess.run(["ip", "netns", "exec", namespace, sys.executable, __file__, *args],
                       text=True, capture_output=True, timeout=4)
    if (p.returncode == 0) != should_pass:
        raise RuntimeError((args, p.returncode, p.stdout, p.stderr))
    return p.stdout.strip()


def matrix(port, expected, destination=RESOLVERS, should_pass=True):
    actual = []
    for n, (resolver, name) in enumerate(zip(destination, NAMES)):
        for transport in ("tcp", "udp"):
            print("DNS", resolver, port, transport, flush=True)
            answer_ip = client("dns", resolver, str(port), name, transport, should_pass=should_pass)
            if should_pass:
                if expected:
                    assert answer_ip == expected[n], answer_ip
                else:
                    assert ipaddress.ip_address(answer_ip) in PREFIXES[n], answer_ip
                if transport == "tcp":
                    actual.append(answer_ip)
                else:
                    assert actual[-1] == answer_ip
    return actual


def regression(stack):
    lab.topology()
    for i, ip in enumerate(DOMESTIC):
        lab.run("ip", "-n", "peer", "addr", "add", f"{ip}/{128 if i else 32}", "dev", "peer0", *(["nodad"] if i else []))
    config()
    # Use OpenWrt's own ucode binary and fs module to translate real dual-stack
    # interface addresses in the same way the production runner does at boot.
    root = Path("/tmp/openwrt")
    scratch = root / "tmp"
    scratch.mkdir(exist_ok=True)
    (scratch / "network-settings.uc").write_bytes(Path("/network-settings.uc").read_bytes())
    (scratch / "boot.json").write_bytes(Path("/tmp/config.json").read_bytes())
    def materialize():
        (scratch / "addresses.json").write_bytes(
            lab.run("ip", "-j", "address", "show", "dev", "lan0", capture_output=True).stdout)
        result = lab.run("/usr/bin/ucode", "/tmp/network-settings.uc",
                         preexec_fn=lambda: os.chroot(root), cwd=root, capture_output=True,
                         env=dict(os.environ, BOOT="/tmp/boot.json", ADDRESSES="/tmp/addresses.json",
                                  PERSISTENT="/private")).stdout
        return json.loads(result)
    materialized = materialize()
    assert set(materialized["dns_listen"]) == {LAN[0] + ":17894", "[::]:17894"}
    assert materialized["dns_ipv6_interface"] == "lan0"
    guest_boot = Path("/tmp/config.json")
    settings = json.loads(guest_boot.read_text())
    settings["dns_listen"] = [s.replace(":17894", ":" + str(DNS_PORT)) for s in materialized["dns_listen"]]
    settings["dns_ipv6_interface"] = materialized["dns_ipv6_interface"]
    guest_boot.write_text(json.dumps(settings))
    assert materialized["fake_ip_state"] == "/private/fake-ip.state" and materialized["transparent_udp"]
    print("PASS production boot settings compiled by OpenWrt ucode for dual-stack LAN addresses")
    for kind in ("resolver", "exit"):
        start(stack, "peer", sys.executable, __file__, "serve", kind)
        lab.wait_for(Path(f"/tmp/{kind}-ready").exists, kind)
    fronts = [start(stack, "peer", "/sing-box", "run", "-c", f"/tmp/front{i}.json") for i in range(2)]
    lab.arm_wire_counters()
    lab.run("ip", "netns", "exec", "peer", "nft", "-f", "-", input=(
        f'add rule inet witness ingress iifname "peer0" udp dport {RELAY_PORT} counter comment "relay"\n'
        'add rule inet witness ingress iifname "peer0" meta l4proto { udp, tcp } th dport 53 counter comment "dns"\n'
    ).encode())
    for addr in RESOLVERS:
        client("udp", addr)
    for addr in lab.EXITS:
        client("udp", addr, str(RELAY_PORT))
        lab.run(*lab.client_args("direct-exit", addr))
    matrix(53, DECOYS)
    baseline = lab.wire_counts()
    assert baseline["udp443"] >= 2 and baseline["relay"] >= 2 and baseline["exit"] >= 2 and baseline["dns"] >= 4, baseline
    saved_dns = [r for r in lab.records() if r[0] == "resolver"]
    assert len(saved_dns) == 4
    def system_network(action):
        lab.run("sh", "/transparent.sh", "system-" + action, "lan0", "18101", str(DNS_PORT))

    # A local management service stays reachable while WAN and DNS are guarded,
    # including when the Rust process has not yet started, and after it exits.
    management = socket.socket()
    stack.callback(management.close)
    management.bind((LAN[0], 18380))
    management.listen(8)
    def check_management():
        lab.run("ip", "netns", "exec", "client", sys.executable, "-c",
                "import socket; s=socket.create_connection(('10.73.1.1',18380),1); s.close()")
        management.settimeout(1)
        conn, _ = management.accept()
        conn.close()
    system_network("guard")
    check_management()
    def check_offload(uci_value, expected):
        result = subprocess.run(["sh", "-c",
            '. /world-network.sh; uci() { echo "$VALUE"; }; world_check_offload'],
            env=dict(os.environ, VALUE=uci_value), capture_output=True)
        assert result.returncode == expected, result
        if expected == 78:
            assert result.stderr.strip() == b"world_flow_offload_incompatible", result
    check_offload("1", 78)
    check_offload("0", 0)
    # Cold boot drops forwarding even when fw4 subsequently registers a real
    # accelerated path. Checking a candidate must leave the existing guard intact.
    lab.run("nft", "-f", "-", input=(
        'add table inet offload_fixture\n'
        'add flowtable inet offload_fixture f { hook ingress priority 0; devices = { lan0, wan0 }; }\n'
        'add chain inet offload_fixture forward { type filter hook forward priority 0; policy accept; }\n'
        'add rule inet offload_fixture forward meta l4proto { tcp, udp } flow add @f\n'
    ).encode())
    check_offload("0", 78)
    assert subprocess.run(["sh", "/transparent.sh", "system-start", "lan0", "18101", str(DNS_PORT)],
                          capture_output=True).returncode != 0
    for addr in RESOLVERS:
        client("udp", addr, should_pass=False)
    assert baseline == lab.wire_counts()
    check_management()
    lab.run("nft", "delete", "table", "inet", "offload_fixture")
    check_offload("0", 0)
    print("PASS configured or active flow offload rejected; pre-armed cold-boot guard kept both WAN families at zero")
    # The client was able to reach the peer directly before installing the guard.
    client("udp", RESOLVERS[0], should_pass=False)
    assert lab.wire_counts() == baseline
    # A router with no WANv6 or LANv6 yet must keep working over IPv4.
    for dev in ("lan0", "wan0"):
        Path(f"/proc/sys/net/ipv6/conf/{dev}/disable_ipv6").write_text("1")
    assert materialize() == materialized
    start(stack, None, sys.executable, __file__, "serve", "localdns")
    lab.wait_for(Path("/tmp/localdns-ready").exists, "localdns")
    os.environ["ELYSIUM_WORLD_LOCAL_DNS_ZONES"] = "/lan/"
    os.environ["ELYSIUM_WORLD_LOCAL_DNS_PORT"] = "18553"
    core = start(stack, None, "/world-core", "/tmp/config.json")
    lab.wait_for(lambda: Path(lab.SOCKET).exists() or core.poll() is not None, "core")
    assert core.poll() is None
    system_network("start")
    check_management()
    try:
        if Path("/front-pair").read_text() == "trojan":
            import udp_policy
            udp_policy.exercise(stack)
        for i, name in enumerate(NAMES):
            for transport in ("tcp", "udp"):
                assert ipaddress.ip_address(client("dns", LAN[0], "53", name, transport)) in PREFIXES[i]
        print("PASS IPv4-only LAN and WAN boot: A+AAAA over both IPv4 transports")
        for dev, prefix in (("lan0", 1), ("wan0", 2)):
            Path(f"/proc/sys/net/ipv6/conf/{dev}/disable_ipv6").write_text("0")
            lab.run("ip", "-6", "addr", "add", f"fd73:{prefix}::1/64", "dev", dev, "nodad")
        # Enabling IPv6 starts Duplicate Address Detection on the link-local
        # address. First establish ordinary LAN reachability, independently of DNS.
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as availability:
            availability.bind((LAN[1], 18381))
            availability.listen()
            def lan6_ready():
                return subprocess.run(["ip", "netns", "exec", "client", sys.executable, "-c",
                    "import socket; socket.create_connection(('fd73:1::1',18381),0.3).close()"],
                    capture_output=True).returncode == 0
            lab.wait_for(lan6_ready, "native IPv6 LAN address")
        fake = matrix(53, None)
        for transport in ("tcp", "udp"):
            assert client("dns", RESOLVERS[0], "53", "router.lan", transport) == DECOYS[0]
        assert len([r for r in lab.records() if r[0] == "localdns"]) == 2
        print("PASS configured local zone used only the router resolver; public names still received Fake IPs")
        assert matrix(53, fake, LAN) == fake
        print("PASS transparent IPv4 and IPv6 UDP+TCP DNS, external and LAN resolver addresses", fake)
        lab.run("ip", "-6", "addr", "add", "fe80::47/64", "dev", "lan0", "nodad")
        for prefix in ("2001:db8:10", "2001:db8:20"):
            delegated = prefix + "::1"
            lab.run("ip", "-6", "addr", "add", delegated + "/64", "dev", "lan0", "nodad")
            for addr in (LAN[1], "fe80::47%client0", delegated, RESOLVERS[1]):
                for index, name in enumerate(NAMES):
                    for transport in ("udp", "tcp"):
                        assert client("dns", addr, "53", name, transport) == fake[index]
            lab.run("ip", "-6", "addr", "del", delegated + "/64", "dev", "lan0")
        assert baseline == lab.wire_counts()
        print("PASS late and renewed IPv6 prefixes: ULA, link-local, GUA and external DNS, A+AAAA over TCP+UDP; no WAN DNS")
        for transport in ("tcp", "udp"):
            # No firewall rule on loopback masks an accidental unscoped [::] listener.
            for src, addr in (([], "::1"), (["ip", "netns", "exec", "peer"], "fd73:2::1")):
                probe = subprocess.run([*src, sys.executable, __file__, "dns", addr,
                                        str(DNS_PORT), NAMES[0], transport], capture_output=True, timeout=3)
                assert probe.returncode != 0, (addr, transport)
            client("dns", LAN[1], str(DNS_PORT), NAMES[0], transport, should_pass=False)
        print("PASS private IPv6 listener inaccessible on loopback, WAN and untranslated LAN service port")
        lab.run("ip", "netns", "add", "other")
        lab.run("ip", "link", "add", "guestlan", "type", "veth", "peer", "name", "other0")
        lab.run("ip", "link", "set", "other0", "netns", "other")
        lab.run("ip", "link", "set", "guestlan", "up")
        lab.run("ip", "-n", "other", "link", "set", "other0", "up")
        for version, addr, size, client_addr in (("-4", OTHER_LAN[0], "24", "10.73.3.2"),
                                                 ("-6", OTHER_LAN[1], "64", "fd73:3::2")):
            flags = ["nodad"] if version == "-6" else []
            lab.run("ip", version, "addr", "add", addr + "/" + size, "dev", "guestlan", *flags)
            lab.run("ip", "-n", "other", version, "addr", "add", client_addr + "/" + size, "dev", "other0", *flags)
        start(stack, None, sys.executable, __file__, "serve", "otherdns")
        lab.wait_for(Path("/tmp/otherdns-ready").exists, "other LAN DNS")
        for i, addr in enumerate(OTHER_LAN):
            for transport in ("tcp", "udp"):
                assert client("dns", addr, "53", NAMES[i], transport, namespace="other") == DECOYS[i]
                client("dns", addr, str(DNS_PORT), NAMES[i], transport, namespace="other", should_pass=False)
        print("PASS second LAN kept its own IPv4/IPv6 DNS on port 53 and could not query World's private port")
        lab.run("nft", "flush", "chain", "inet", "elysium_world_core_v1", "dns")
        matrix(53, None, should_pass=False)
        assert [r for r in lab.records() if r[0] == "resolver"] == saved_dns
        assert lab.wire_counts() == baseline
        system_network("start")
        assert matrix(53, fake) == fake
        print("PASS missing DNS redirect failed closed on fresh TCP/UDP tuples; reinstallation restored both families")

        lab.ctl("apply", "NoUDP")
        # Slot zero belongs to the reserved Fake-IP ranges and is never assigned.
        for addr in (str(prefix.network_address) for prefix in PREFIXES):
            for case in ("unmapped", "ordinary", "other-port"):
                print("UNMAPPED_FEEDBACK", addr, case, client("feedback", addr, case), flush=True)
        for case in ("disabled", "silent"):
            if case == "silent":
                lab.ctl("apply", "A")
                Path("/tmp/origin-silent").touch()
            for i, addr in enumerate(fake):
                before = sum(row[0:2] == ["origin", RESOLVERS[i]] for row in lab.records())
                samples = [json.loads(client("feedback", addr, case)) for _ in range(3)]
                ordinary = json.loads(client("feedback", addr, "ordinary"))
                after = sum(row[0:2] == ["origin", RESOLVERS[i]] for row in lab.records())
                assert after - before == (4 if case == "silent" else 0), (case, addr, after - before)
                print("QUIC_FEEDBACK", json.dumps(dict(ip=4 if i == 0 else 6, case=case, budget_ms=QUIC_BUDGET_MS,
                      samples=samples, ordinary_udp=ordinary, origin_packets=after-before)), flush=True)
        Path("/tmp/origin-silent").unlink()
        assert lab.wire_counts() == baseline
        def check_routes(front, landing):
            for i, dest in enumerate(fake):
                offset = len(lab.records())
                client("udp", dest)
                window = lab.records()[offset:]
                assert ["relay", NAMES[i] + "/" + landing, front] in window, window
                exit_source = ("fd73:2::" + landing.split(".")[-1]) if i else landing
                assert ["origin", RESOLVERS[i], exit_source] in window, window
        check_routes(lab.FRONTS[0], lab.EXITS[0])
        def flow_ids():
            rows = json.loads(lab.ctl("connections"))["connections"]
            return {r["destination"]: r["id"] for r in rows
                    if r["network"] == "udp" and r["source"].endswith(":39817")}
        for addr in DOMESTIC:
            client("udp", addr, str(DOMESTIC_PORT))
        before_ids = flow_ids()
        assert len(before_ids) == 4, before_ids
        lab.ctl("select", "Spare", "Front2")
        check_routes(lab.FRONTS[0], lab.EXITS[0])
        for addr in DOMESTIC:
            client("udp", addr, str(DOMESTIC_PORT))
        assert before_ids == flow_ids(), ("unrelated selection replaced live UDP flows", before_ids, flow_ids())
        lab.ctl("select", "Fronts", "Front2")
        check_routes(lab.FRONTS[1], lab.EXITS[0])
        after_ids = flow_ids()
        for dest, old_id in before_ids.items():
            assert (after_ids[dest] == old_id) == dest.endswith(f":{DOMESTIC_PORT}"), (dest, old_id, after_ids)
        offset = len(lab.records())
        lab.ctl("select", "Domestic", "REJECT")
        for addr in DOMESTIC:
            client("udp", addr, str(DOMESTIC_PORT), should_pass=False)
        assert not any(row[0] == "domestic" for row in lab.records()[offset:])
        check_routes(lab.FRONTS[1], lab.EXITS[0])
        assert flow_ids() == {dest: ident for dest, ident in after_ids.items() if not dest.endswith(f":{DOMESTIC_PORT}")}
        print("PASS IPv4/IPv6: unrelated selection preserved four UDP flows; front change replaced only proxy flows; DIRECT-to-REJECT delivered zero packets")
        check_diagnostics()
        lab.ctl("apply", "B")
        check_routes(lab.FRONTS[0], lab.EXITS[1])
        print("PASS stable UDP client tuples recovered the domain policy and changed front/exit across generations")
        if Path("/front-pair").read_text() == "hy2-anytls":
            test_anytls_options(stack)
            lab.ctl("apply","B")
        lab.kill(fronts[0])
        for addr in fake:
            client("udp", addr, should_pass=False)
        # Without capture these literal addresses are reachable from the client.
        for addr in RESOLVERS:
            client("udp", addr, should_pass=False)
        assert lab.wire_counts() == baseline
        assert [r for r in lab.records() if r[0] == "resolver"] == saved_dns
        print("PASS front offline: zero additional WAN packets to landing TCP or target UDP/443 and no DNS bypass")
        for i, resolver in enumerate(RESOLVERS):
            assert client("dns", resolver, "53", NAMES[i], "udp", "49385") == fake[i]
        lab.kill(core)
        check_management()
        start(stack, None, sys.executable, __file__, "serve", "rogue")
        lab.wait_for(Path("/tmp/rogue-ready").exists, "replacement DNS listener")
        for i, addr in enumerate(LAN):
            for tcp in (True, False):
                assert dns_client(addr, DNS_PORT, NAMES[i], tcp) == DECOYS[i]
        baseline_rogue = [r for r in lab.records() if r[0] == "rogue"]
        for i, resolver in enumerate(RESOLVERS):
            client("dns", resolver, "53", NAMES[i], "udp", "49385", should_pass=False)
        matrix(53, None, should_pass=False)
        matrix(DNS_PORT, None, LAN, should_pass=False)
        assert [r for r in lab.records() if r[0] == "rogue"] == baseline_rogue
        assert [r for r in lab.records() if r[0] == "resolver"] == saved_dns
        assert lab.wire_counts() == baseline
        print("PASS after core termination: ordinary replacement on the same port received zero LAN DNS, including reused UDP tuples")
        print("WAN counter increments during protected window:", {k: v - baseline[k] for k, v in lab.wire_counts().items()})
    except Exception:
        # Break down incomplete TCP handshakes, UDP and the socket lookup independently.
        groups = {
            "original53": "ct original proto-dst 53", "dnat": "ct status dnat",
            "moved": f"meta l4proto {{ udp, tcp }} th dport {DNS_PORT}", "marked": "socket mark 0x02000000",
            "unmarked": "socket mark 0", "tcpsyn": "tcp flags & (syn | ack) == syn",
            "tcpack": "tcp flags & ack == ack", "udp": "meta l4proto udp",
        }
        for label, expr in groups.items():
            lab.run("nft", "-f", "-", input=(f'insert rule inet elysium_world_core_v1 local_guard '
                    f'iifname "lan0" {expr} counter comment "{label}"\n').encode())
        for i, addr in enumerate(RESOLVERS):
            for transport in ("udp", "tcp"):
                result = subprocess.run(["ip", "netns", "exec", "client", sys.executable, __file__, "dns",
                          addr, "53", NAMES[i], transport], capture_output=True, text=True)
                print("RECHECK", addr, transport, result.returncode, result.stdout.strip())
        print(subprocess.run(["nft", "list", "table", "inet", "elysium_world_core_v1"], capture_output=True, text=True).stdout)
        raise
    finally:
        system_network("stop")


def check_diagnostics():
    def read():
        status = json.loads(lab.ctl("status"))
        assert status["active"] == "A" and status["selections"]["Domestic"] == "REJECT"
        diag = status["diagnostics"]
        assert diag["version"] == 1 and re.fullmatch(r"[0-9a-f]{16}", diag["instance"])
        assert diag["preconnect"]["enabled"] is False
        assert all(set(row) == {"ingress", "stage", "errors", "timeouts"} for row in diag["failures"])
        assert all(set(row) == {"ingress", "count"} for row in diag["policyRejects"])
        rejects = {row["ingress"]: row["count"] for row in diag["policyRejects"]}
        assert set(rejects) == {"socks", "transparentTcp", "transparentUdp"}
        return diag, {(row["ingress"], row["stage"]): row for row in diag["failures"]}, rejects

    before, counts, previous_rejects = read()
    assert counts["transparentUdp", "udp-first-reply"]["timeouts"] >= 6
    assert previous_rejects["transparentUdp"] >= 2
    prior_tcp = counts.get(("transparentTcp", "policy"), {}).get("errors", 0)
    prior_socks = counts.get(("socks", "policy"), {}).get("errors", 0)
    with socket.create_connection(("127.0.0.1", 18100), 3) as sock, sock.makefile("rb") as reader:
        sock.sendall(bytes.fromhex("050100"))
        assert reader.read(2) == bytes.fromhex("0500")
        sock.sendall(bytes.fromhex("05010001") + socket.inet_aton(DOMESTIC[0]) + struct.pack("!H", DOMESTIC_PORT))
        assert reader.read(10)[1] == 2
    lab.run("ip", "netns", "exec", "client", sys.executable, "-c",
            "import socket,sys; s=socket.create_connection((sys.argv[1],int(sys.argv[2])),2); assert s.recv(1)==b''",
            DOMESTIC[0], str(DOMESTIC_PORT))
    after, counts, rejects = read()
    assert before["instance"] == after["instance"]
    assert counts.get(("transparentTcp", "policy"), {}).get("errors", 0) == prior_tcp
    assert counts.get(("socks", "policy"), {}).get("errors", 0) == prior_socks
    assert rejects["transparentTcp"] == previous_rejects["transparentTcp"] + 1
    assert rejects["socks"] == previous_rejects["socks"] + 1
    assert not any(value in json.dumps(after) for value in (*NAMES, *DOMESTIC, "Front1", "fixture"))
    print("DIAL_DIAGNOSTICS", json.dumps(after, sort_keys=True))
    print("PASS ctl status diagnostics: selected REJECT counted per ingress; UDP first-reply timeouts retained; fixed fields only")


def test_anytls_options(stack):
    start(stack, "peer", sys.executable, __file__, "serve", "echo")
    lab.wait_for(Path("/tmp/echo-ready").exists, "AnyTLS fixture origin")
    lab.run("nft", "-f", "-", input=(
        'add table inet anytls_observer\n'
        'add chain inet anytls_observer out { type filter hook output priority 0; policy accept; }\n'
        f'add rule inet anytls_observer out ip daddr {lab.FRONTS[1]} tcp dport {lab.FRONT_PORT} tcp flags & (syn | ack) == syn counter\n'
    ).encode())
    def handshakes():
        result = lab.run("nft","list","chain","inet","anytls_observer","out",capture_output=True,text=True)
        return int(re.search(r"counter packets (\d+)",result.stdout)[1])
    def probe(success):
        with socket.create_connection(("127.0.0.1",18100),3) as sock, sock.makefile("rb") as reader:
            sock.sendall(b"\5\1\0")
            assert reader.read(2) == b"\5\0"
            sock.sendall(b"\5\1\0\1"+socket.inet_aton(RESOLVERS[0])+struct.pack("!H",19643))
            reply = reader.read(10)
            if success:
                assert len(reply)==10 and reply[1]==0, reply
                sock.sendall(b"e")
                assert reader.read(1)==b"e" and reader.read(1)==b""
            else:
                assert len(reply)==10 and reply[1]!=0, reply
    lab.ctl("apply","ShortIdle")
    probe(True)
    time.sleep(0.25)
    probe(True)
    assert handshakes()==1, "idle AnyTLS connection was not reused"
    time.sleep(12.5)
    probe(True)
    assert handshakes()==2, "AnyTLS 6-second timeout/6-second cleanup did not retire idle transport"
    lab.ctl("apply","WrongAlpn")
    probe(False)
    assert handshakes()==3
    print("PASS AnyTLS ALPN h2 negotiated; mismatched ALPN refused; immediately reused TLS and expired it within two configured 6-second intervals")


if __name__ == "__main__":
    mode, *args = sys.argv[1:]
    if mode == "run":
        with ExitStack() as stack:
            regression(stack)
    elif mode == "serve":
        asyncio.run(servers(*args))
    elif mode == "dns":
        print(dns_client(args[0], int(args[1]), args[2], args[3] == "tcp",
                         int(args[4]) if len(args) > 4 else None))
    elif mode == "udp":
        udp_client(args[0], int(args[1]) if len(args) > 1 else 443)
    elif mode == "feedback":
        print(json.dumps(feedback_probe(*args)))
