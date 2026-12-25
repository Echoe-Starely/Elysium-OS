"""Exercise transparent DIRECT connections with an offline DNS server and SYN witnesses."""
from contextlib import ExitStack
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import struct
import subprocess
import sys
import time

import lab


BLACK = "192.0.2.20"
GOOD = "192.0.2.21"
DENIED = "192.0.2.22"
OTHER_BLACK = "192.0.2.23"
GOOD6 = "2001:db8:73::21"
ADDRESSES = {"single": [GOOD], "domain": [BLACK, GOOD], "strict": [BLACK, GOOD6],
             "mixed": [GOOD, DENIED], "dead": [BLACK, OTHER_BLACK], "truncated": [GOOD, GOOD6]}
LABELS = {BLACK: "primary", GOOD: "healthy4", DENIED: "denied",
          OTHER_BLACK: "backupBlackhole", GOOD6: "healthy6"}
BODY = bytes(range(256)) * 1024
DIGEST = hashlib.sha256(BODY).hexdigest()
POST_BODY = b"one request from the isolated client"
REQUESTS = Path("/tmp/cdn-requests")
LOG = Path("/tmp/world-core.log")


def dns_question(packet):
    labels = []
    pos = 12
    while packet[pos]:
        end = pos + 1 + packet[pos]
        labels.append(packet[pos + 1:end].decode("ascii"))
        pos = end
    return ".".join(labels), struct.unpack_from("!H", packet, pos + 1)[0], pos + 5


def serve_dns():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 18561))
        Path("/tmp/dns-ready").touch()
        while True:
            packet, source = sock.recvfrom(4096)
            name, qtype, end = dns_question(packet)
            ips = [ipaddress.ip_address(a) for a in ADDRESSES.get(name.removesuffix(".cdn.test"), [])]
            answers = [ip.packed for ip in ips if (ip.version, qtype) in ((4, 1), (6, 28))]
            header = packet[:2] + struct.pack("!5H", 0x8180, 1, len(answers), 0, 0)
            data = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 30, len(ip)) + ip for ip in answers)
            sock.sendto(header + packet[12:end] + data, source)


def serve_origin(addr):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/server.pem", "/server.key")
    with socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET) as listener:
        listener.bind((addr, 443))
        listener.listen()
        Path("/tmp/ready-" + addr).touch()
        while True:
            client, _ = listener.accept()
            with context.wrap_socket(client, server_side=True) as stream:
                header = b""
                while b"\r\n\r\n" not in header:
                    chunk = stream.recv(4096)
                    if not chunk:
                        raise EOFError("incomplete request")
                    header += chunk
                    assert len(header) < 8192
                headers, received = header.split(b"\r\n\r\n", 1)
                request = headers.split(b"\r\n", 1)[0].decode()
                partial = request == "POST /truncated HTTP/1.1"
                if partial:
                    while len(received) < len(POST_BODY):
                        chunk = stream.recv(4096)
                        assert chunk, "client closed before sending the complete POST"
                        received += chunk
                    assert received == POST_BODY
                with REQUESTS.open("a") as log:
                    print(json.dumps([addr, request]), file=log)
                stream.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(BODY)}\r\nConnection: close\r\n\r\n".encode()
                               + (BODY[:1024] if partial else BODY))


def fake_address(name):
    query = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    packet = struct.pack("!6H", 3709, 0x0100, 1, 0, 0, 0) + query + struct.pack("!2H", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(packet, ("10.73.1.1", 53))
        answer = sock.recv(4096)
    ident, flags, questions, answers, _, _ = struct.unpack_from("!6H", answer)
    assert ident == 3709 and flags & 0x800f == 0x8000 and questions == answers == 1
    _, _, end = dns_question(answer)
    # World may encode the owner as a pointer or a full domain name.
    if answer[end] & 0xc0 == 0xc0:
        end += 2
    else:
        while answer[end]:
            end += answer[end] + 1
        end += 1
    rtype, klass, _, size = struct.unpack_from("!HHIH", answer, end)
    assert (rtype, klass, size) == (1, 1, 4)
    fake = ipaddress.ip_address(answer[end + 10:end + 14])
    assert fake in ipaddress.ip_network("198.18.0.0/15"), fake
    return str(fake)


def client(label):
    name = label + ".cdn.test"
    addr = BLACK if label == "literal" else fake_address(name)
    context = ssl.create_default_context(cafile="/ca.pem")
    start = time.monotonic()
    result = {"literalIp" if label == "literal" else "fakeIp": addr}
    try:
        # Python omits TLS SNI for a literal IP, just as this case omits DNS.
        tls_name = addr if label == "literal" else name
        with socket.create_connection((addr, 443), timeout=6) as sock, context.wrap_socket(sock, server_hostname=tls_name) as tls:
            if label == "truncated":
                tls.sendall(f"POST /truncated HTTP/1.1\r\nHost: {name}\r\nContent-Length: {len(POST_BODY)}\r\nConnection: close\r\n\r\n".encode()
                            + POST_BODY)
            else:
                tls.sendall(f"GET /{label} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
            response = http.client.HTTPResponse(tls)
            response.begin()
            body = response.read()
            assert response.status == 200 and hashlib.sha256(body).hexdigest() == DIGEST
            result.update(bytes=len(body), sha256=DIGEST)
    except ssl.SSLCertVerificationError:
        raise
    except http.client.IncompleteRead as error:
        assert label == "truncated" and error.partial == BODY[:1024]
        result.update(error="IncompleteRead", partialBytes=len(error.partial))
    except (ssl.SSLEOFError, ConnectionError, TimeoutError) as error:
        result["error"] = type(error).__name__
    result["clientMs"] = round((time.monotonic() - start) * 1000)
    print(json.dumps(result))


def configure():
    lab.topology()
    lab.run("ip", "route", "add", "192.0.2.0/24", "via", "10.73.2.2")
    lab.run("ip", "-6", "route", "add", "2001:db8:73::/64", "via", "fd73:2::2")
    rules = []
    for addr, label in LABELS.items():
        family = "ip6" if ":" in addr else "ip"
        prefix = ["-6"] if family == "ip6" else []
        lab.run("ip", "-n", "peer", *prefix, "address", "add", addr + ("/128" if prefix else "/32"),
                "dev", "peer0", *(["nodad"] if prefix else []))
        action = " drop" if addr in (BLACK, OTHER_BLACK) else ""
        rules.append(f'iifname "peer0" {family} daddr {addr} tcp dport 443 tcp flags & (syn | ack) == syn counter{action} comment "{label}"')
    table = "table inet witness {\nchain ingress {\ntype filter hook prerouting priority -300; policy accept;\n" + "\n".join(rules) + "\n}\n}"
    lab.run("ip", "netns", "exec", "peer", "nft", "-f", "-", input=table.encode())
    Path("/tmp/wctl").mkdir(mode=0o700)
    profile = {"proxies": [{"name": "unused", "type": "trojan", "server": "10.73.2.2", "port": 9443,
                            "sni": "domain.cdn.test", "password": "fixture", "ca-str": Path("/ca.pem").read_text()}],
               "ipv6": True, "dns": {"enable": True, "ipv6": True, "enhanced-mode": "fake-ip",
                                    "nameserver": ["127.0.0.1:18561"]},
               "rules": [*(f"DOMAIN,{name}.cdn.test,DIRECT" for name in ("domain", "dead", "single", "truncated")),
                         f"IP-CIDR,{DENIED}/32,REJECT", "IP-CIDR,192.0.2.0/24,DIRECT",
                         "IP-CIDR6,2001:db8:73::/64,DIRECT", "MATCH,REJECT"]}
    Path("/tmp/cdn.yaml").write_text(json.dumps(profile))
    Path("/tmp/bootstrap.json").write_text(json.dumps(dict(
        listen="127.0.0.1:18100", transparent_listen=["127.0.0.1:18101", "[::1]:18101"],
        transparent_udp=True, dns_listen=["10.73.1.1:18153", "[fd73:1::1]:18153"],
        control_socket=lab.SOCKET, connect_timeout_ms=1800, active="fixture", profiles={"fixture": "/tmp/cdn.yaml"})))


def counts():
    output = lab.run("ip", "netns", "exec", "peer", "nft", "list", "chain", "inet", "witness", "ingress",
                     capture_output=True, text=True).stdout
    return {label: int(count) for count, label in re.findall(r'counter packets (\d+) bytes \d+(?: drop)? comment "(\w+)"', output)}


def reports():
    records = []
    for line in LOG.read_text().splitlines():
        match = re.search(r"world-direct-(target|dial) (\{.*\})", line)
        if match:
            records.append(dict(event=match[1], **json.loads(match[2])))
    return records


def verify_reports(rows, label):
    targets = [r for r in rows if r["event"] == "target" and r["target"] == label + ".cdn.test"]
    assert len(targets) == 1, (label, rows)
    target, = targets
    assert target["source"] == "10.73.1.2" and target["port"] == 443
    events = [r for r in rows if r["event"] == "dial" and (r["instance"], r["connectionId"]) ==
              (target["instance"], target["connectionId"])]
    assert len(events) == 2 and {r["index"] for r in events} == {1, 2}, events
    first, second = sorted(events, key=lambda r: r["index"])
    assert first["trigger"] == "primary" and second["trigger"] == "staggered"
    assert all(r["attemptCount"] == 2 and r["candidateCount"] == 2 and r["startMs"] <= r["endMs"] for r in events)
    if label != "dead":
        assert first["attemptResult"] == "cancelled" and second["attemptResult"] == "connected"
        assert all(r["winner"] == 2 and r["result"] == "backup" for r in events)
        assert first["family"] == "ipv4" and second["family"] == ("ipv6" if label == "strict" else "ipv4")
    else:
        assert all(r["winner"] is None and r["result"] == "timeout" for r in events)
    return [target, first, second]


def run(mode):
    configure()
    evidence = {"mode": mode, "worldCoreSha256": hashlib.sha256(Path("/world-core").read_bytes()).hexdigest(), "cases": {}}
    with ExitStack() as stack:
        def start(*args, **kw):
            child = subprocess.Popen(args, **kw)
            stack.callback(lab.kill, child)
            return child
        start(sys.executable, __file__, "dns")
        for addr in (GOOD, GOOD6):
            start("ip", "netns", "exec", "peer", sys.executable, __file__, "origin", addr)
        lab.wait_for(lambda: all(Path("/tmp/" + tag).exists() for tag in ("dns-ready", "ready-" + GOOD, "ready-" + GOOD6)), "fixtures")
        log = stack.enter_context(LOG.open("w"))
        core = start("/world-core", "/tmp/bootstrap.json", stdout=log, stderr=log)
        lab.wait_for(lambda: Path(lab.SOCKET).exists() or core.poll() is not None, "core")
        assert core.poll() is None, LOG.read_text()
        try:
            assert json.loads(lab.ctl("status"))["active"] == "fixture"
        except Exception:
            print(LOG.read_text())
            raise
        lab.run("sh", "/transparent.sh", "system-start", "lan0", "18101", "18153")
        for label in [*ADDRESSES, "literal"]:
            before = counts()
            assert before.keys() == set(LABELS.values()), before
            proc = subprocess.run(("ip", "netns", "exec", "client", sys.executable, __file__, "client", label),
                                  capture_output=True, text=True)
            assert proc.returncode == 0, (label, proc.stdout, proc.stderr, LOG.read_text())
            result = json.loads(proc.stdout)
            after = counts()
            delta = {k: v - before[k] for k, v in after.items() if v != before[k]}
            requests = [row for line in REQUESTS.read_text().splitlines() if (row := json.loads(line))[1].endswith(f" /{label} HTTP/1.1")]
            transferred = label == "single" or (mode == "candidate" and label in ("domain", "strict"))
            assert ("sha256" in result) == transferred and len(requests) == int(transferred or label == "truncated"), (label, result, delta, requests, LOG.read_text())
            if label == "truncated":
                assert result.get("partialBytes") == 1024 and requests == [[GOOD, "POST /truncated HTTP/1.1"]]
            contacted = {"single": [GOOD], "domain": [BLACK, GOOD], "strict": [BLACK, GOOD6],
                         "mixed": [], "dead": [BLACK, OTHER_BLACK], "truncated": [GOOD], "literal": [BLACK]}[label]
            if mode == "baseline":
                contacted = contacted[:1]
            assert set(delta) == {LABELS[addr] for addr in contacted}, (label, delta)
            result.update(synPackets=delta, originRequests=requests)
            if mode == "candidate" and label in ("domain", "strict", "dead"):
                result["log"] = verify_reports(reports(), label)
            if mode == "candidate" and label == "literal":
                target, = [row for row in reports() if row["event"] == "target" and row["target"] == BLACK]
                dial, = [row for row in reports() if row["event"] == "dial" and
                         (row["instance"], row["connectionId"]) == (target["instance"], target["connectionId"])]
                assert dial["candidateCount"] == dial["attemptCount"] == 1 and dial["result"] == "timeout"
                result["log"] = [target, dial]
            evidence["cases"][label] = result
        if mode == "candidate":
            status = json.loads(lab.ctl("status"))["diagnostics"]
            recent = {row["connectionId"]: row for row in status["recentDirectDials"]}
            for label in ("domain", "strict", "dead", "literal"):
                target, first, *_ = evidence["cases"][label]["log"]
                row = recent[target["connectionId"]]
                assert status["instance"] == target["instance"]
                assert (row["winner"], row["result"], row["attemptCount"]) == (
                    first["winner"], first["result"], first["attemptCount"])
            primary, = [row for row in recent.values() if row["result"] == "primary" and row["candidateCount"] == 1]
            assert primary["winner"] == primary["attemptCount"] == 1
            assert primary["connectionId"] not in {row["connectionId"] for row in reports()}
            evidence["status"] = {"instance": status["instance"], "recentDirectDialCount": len(recent),
                                  "healthySingleConnectionId": primary["connectionId"], "healthySingleSyslogRows": 0}
        for line in LOG.read_text().splitlines():
            if line.startswith(("world-direct-target ", "world-direct-dial ")):
                print(line)
        print("WORLD-DIRECT-EVIDENCE " + json.dumps(evidence))


if __name__ == "__main__":
    action = sys.argv[1]
    if action == "dns":
        serve_dns()
    elif action == "origin":
        serve_origin(sys.argv[2])
    elif action == "client":
        client(sys.argv[2])
    else:
        run(action)
