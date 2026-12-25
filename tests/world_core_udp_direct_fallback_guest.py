"""Exercise DIRECT UDP/QUIC address selection in the isolated transparency guest.

The first QUIC Initial is sent to a black-holed address and a healthy address is
available in the same DNS answer. A passing candidate must let the first packet
probe both addresses at most once, return the first response, and send later
packets only to the selected address. The baseline mode records the current
single-address behavior for comparison.
"""
from contextlib import ExitStack
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time

import lab


BLACK = "192.0.2.20"
GOOD4 = "192.0.2.21"
OTHER_BLACK = "192.0.2.23"
SLOW4 = "192.0.2.24"
BLACK6 = "2001:db8:73::20"
GOOD6 = "2001:db8:73::21"
NAMES = {
    "quic": [BLACK, GOOD4],
    "quic-strict": [BLACK, OTHER_BLACK, GOOD6],
    "quic-dead": [BLACK, OTHER_BLACK],
    "quic-slow": [SLOW4, OTHER_BLACK],
    "quic-conflict": [BLACK, GOOD4],
    "single": [GOOD4],
    "udp-one-way": [BLACK, GOOD4],
}
EARLY_FOLLOWUP = {"quic", "quic-strict", "quic-slow", "udp-one-way"}
FOLLOWUP = b"world-quic-followup"
ONE_WAY = b"world-direct-udp"
LABELS = {BLACK: "primary4", GOOD4: "healthy4", OTHER_BLACK: "backup4", SLOW4: "slow4",
          BLACK6: "primary6", GOOD6: "healthy6"}
UDP_LOG = Path("/tmp/udp-origin-packets")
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
            label = name.removesuffix(".cdn.test")
            addresses = NAMES.get(label, [GOOD4])
            answers = [ipaddress.ip_address(addr).packed for addr in addresses
                       if (ipaddress.ip_address(addr).version, qtype) in ((4, 1), (6, 28))]
            header = packet[:2] + struct.pack("!5H", 0x8180, 1, len(answers), 0, 0)
            data = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 30, len(ip)) + ip
                            for ip in answers)
            sock.sendto(header + packet[12:end] + data, source)


def serve_origin(addr):
    family = socket.AF_INET6 if ":" in addr else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.bind((addr, 443))
        Path("/tmp/ready-udp-" + addr).touch()
        sequence = 0
        while True:
            packet, source = sock.recvfrom(65535)
            sequence += 1
            with UDP_LOG.open("a", encoding="utf-8") as output:
                json.dump({"address": addr, "bytes": len(packet),
                           "sha256": hashlib.sha256(packet).hexdigest(),
                           "sequence": sequence}, output)
                output.write("\n")
            if addr == SLOW4 and sequence == 1:
                time.sleep(0.45)
            sock.sendto(packet, source)


def fake_address(name):
    query = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"
    packet = struct.pack("!6H", 3709, 0x0100, 1, 0, 0, 0) + query + struct.pack("!2H", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(packet, ("10.73.1.1", 53))
        answer = sock.recv(4096)
    ident, flags, questions, answers, _, _ = struct.unpack_from("!6H", answer)
    assert ident == 3709 and flags & 0x800F == 0x8000 and questions == answers == 1
    _, _, end = dns_question(answer)
    if answer[end] & 0xC0 == 0xC0:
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


def configure():
    lab.topology()
    Path("/tmp/wctl").mkdir(mode=0o700)
    lab.run("ip", "route", "add", "192.0.2.0/24", "via", "10.73.2.2")
    lab.run("ip", "-6", "route", "add", "2001:db8:73::/64", "via", "fd73:2::2")
    for addr in LABELS:
        family = "ip6" if ":" in addr else "ip"
        prefix = ["-6"] if family == "ip6" else []
        lab.run("ip", "-n", "peer", *prefix, "address", "add",
                addr + ("/128" if prefix else "/32"), "dev", "peer0", *( ["nodad"] if prefix else []))
    rules = []
    for addr, label in LABELS.items():
        family = "ip6" if ":" in addr else "ip"
        prefix = "-6" if family == "ip6" else ""
        action = " drop" if addr in (BLACK, OTHER_BLACK, BLACK6) else ""
        rules.append(f'iifname "peer0" {family} daddr {addr} udp dport 443 '
                     f'counter{action} comment "{label}"')
    table = "table inet witness {\nchain ingress {\n"
    table += "type filter hook prerouting priority -300; policy accept;\n"
    table += "\n".join(rules) + "\n}\n}\n"
    lab.run("ip", "netns", "exec", "peer", "nft", "-f", "-", input=table.encode())
    profile = {
        "proxies": [{"name": "unused", "type": "trojan", "server": "10.73.2.2",
                     "port": 9443, "sni": "quic.cdn.test", "password": "fixture",
                     "ca-str": Path("/ca.pem").read_text()}],
        "ipv6": True,
        "dns": {"enable": True, "ipv6": True, "enhanced-mode": "fake-ip",
                "nameserver": ["127.0.0.1:18561"]},
        "rules": [*(f"DOMAIN,{name}.cdn.test,DIRECT" for name in
                    ("quic", "quic-dead", "quic-slow", "single", "udp-one-way")),
                  f"IP-CIDR,{GOOD4}/32,REJECT", "IP-CIDR,192.0.2.0/24,DIRECT",
                  f"IP-CIDR6,{BLACK6}/128,DIRECT", "IP-CIDR6,2001:db8:73::/64,DIRECT",
                  "MATCH,REJECT"],
    }
    Path("/tmp/udp-cdn.yaml").write_text(json.dumps(profile))
    Path("/tmp/bootstrap.json").write_text(json.dumps({
        "listen": "127.0.0.1:18100",
        "transparent_listen": ["127.0.0.1:18101", "[::1]:18101"],
        "transparent_udp": True,
        "dns_listen": ["10.73.1.1:18153", "[fd73:1::1]:18153"],
        "control_socket": lab.SOCKET,
        "connect_timeout_ms": 1800,
        "quic_initial_timeout_ms": 800,
        "active": "fixture",
        "profiles": {"fixture": "/tmp/udp-cdn.yaml"},
    }))


def counts():
    output = lab.run("ip", "netns", "exec", "peer", "nft", "list", "chain", "inet",
                     "witness", "ingress", capture_output=True, text=True).stdout
    return {label: int(count) for count, label in
            re.findall(r'counter packets (\d+) bytes \d+(?: drop)? comment "(\w+)"', output)}


def udp_client(label):
    target = BLACK if label == "literal" else fake_address(label + ".cdn.test")
    payload = ONE_WAY if label == "udp-one-way" else Path("/quic-v1.initial").read_bytes()
    result = {"target": target}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1.5)
        sock.sendto(payload, (target, 443))
        if label in EARLY_FOLLOWUP:
            sock.sendto(FOLLOWUP, (target, 443))
        try:
            echo, peer = sock.recvfrom(65535)
            assert echo == payload
            result.update(initialPeer=peer[0], initialBytes=len(echo))
            if label not in EARLY_FOLLOWUP:
                sock.sendto(FOLLOWUP, (target, 443))
            echo, peer = sock.recvfrom(65535)
            assert echo == FOLLOWUP
            result.update(followupPeer=peer[0], followupBytes=len(echo))
        except socket.timeout:
            result["error"] = "Timeout"
    print(json.dumps(result))


def diagnostics():
    return json.loads(lab.ctl("status"))["diagnostics"]


def origin_packets():
    if not UDP_LOG.exists():
        return []
    return [json.loads(line) for line in UDP_LOG.read_text().splitlines()]


def verify_logs(label, instance, dial):
    reports = []
    for line in LOG.read_text().splitlines():
        tag, _, payload = line.partition(" ")
        if tag in ("world-direct-target", "world-direct-dial"):
            row = json.loads(payload)
            if row["connectionId"] == dial["connectionId"]:
                assert row["instance"] == instance and row["transport"] == "udp", row
                reports.append({"event": tag, **row})
    if label == "single":
        assert not reports, reports
        return reports
    target, *attempts = reports
    assert target["event"] == "world-direct-target", reports
    assert target["target"] == (BLACK if label == "literal" else label + ".cdn.test"), target
    assert target["source"] == "10.73.1.2" and target["port"] == 443, target
    assert (target["result"], target["lastStage"]) == (dial["result"], dial["lastStage"]), target
    assert len(attempts) == dial["attemptCount"], reports
    for row, attempt in zip(attempts, dial["attempts"]):
        assert row["event"] == "world-direct-dial", row
        assert row["result"] == dial["result"] and row["winner"] == dial["winner"], row
        for field in ("candidateCount", "attemptCount"):
            assert row[field] == dial[field], row
        assert row["attemptResult"] == attempt["result"], row
        for field in ("index", "family", "trigger", "startMs", "endMs"):
            assert row[field] == attempt[field], row
    return reports


def run(mode):
    configure()
    UDP_LOG.unlink(missing_ok=True)
    evidence = {"mode": mode, "worldCoreSha256": hashlib.sha256(Path("/world-core").read_bytes()).hexdigest(),
                "cases": {}}
    with ExitStack() as stack:
        def start(*args, **kwargs):
            child = subprocess.Popen(args, **kwargs)
            stack.callback(lab.kill, child)
            return child
        start(sys.executable, __file__, "dns")
        origins = (GOOD4, GOOD6, SLOW4)
        for addr in origins:
            start("ip", "netns", "exec", "peer", sys.executable, __file__, "origin", addr)
        lab.wait_for(lambda: all(Path("/tmp/ready-udp-" + addr).exists()
                                 for addr in origins) and Path("/tmp/dns-ready").exists(), "UDP fixtures")
        log = stack.enter_context(LOG.open("w"))
        core = start("/world-core", "/tmp/bootstrap.json", stdout=log, stderr=log)
        lab.wait_for(lambda: Path(lab.SOCKET).exists() or core.poll() is not None, "core")
        assert core.poll() is None, LOG.read_text()
        assert json.loads(lab.ctl("status"))["active"] == "fixture"
        lab.run("sh", "/transparent.sh", "system-start", "lan0", "18101", "18153")
        cases = [*NAMES, "literal"]
        for label in cases:
            before = counts()
            assert before.keys() == set(LABELS.values()), before
            before_packets = len(origin_packets())
            status = diagnostics()
            before_events = {row["id"] for row in status.get("recentPathEvents", [])}
            before_dials = {row["connectionId"] for row in status.get("recentDirectDials", [])}
            process = subprocess.run(("ip", "netns", "exec", "client", sys.executable,
                                      __file__, "client", label), capture_output=True, text=True, timeout=5)
            assert process.returncode == 0, (label, process.stdout, process.stderr, LOG.read_text())
            result = json.loads(process.stdout)
            after = counts()
            delta = {key: value - before[key] for key, value in after.items() if value != before[key]}
            packets = origin_packets()[before_packets:]
            backup = mode == "candidate" and label in ("quic", "quic-strict")
            expected_success = label in ("single", "quic-slow") or backup
            assert ("error" not in result) == expected_success, (label, result, delta, packets)
            if expected_success:
                winner = {"quic-strict": GOOD6, "quic-slow": SLOW4}.get(label, GOOD4)
                assert [row["address"] for row in packets] == [winner, winner], (label, packets)
                expected = (Path("/quic-v1.initial").read_bytes(), FOLLOWUP)
                assert [(row["bytes"], row["sha256"]) for row in packets] == [
                    (len(payload), hashlib.sha256(payload).hexdigest()) for payload in expected], (label, packets)
                expected_counts = {LABELS[winner]: 2}
                if backup:
                    expected_counts["primary4"] = 1
                elif mode == "candidate" and label == "quic-slow":
                    expected_counts["backup4"] = 1
            else:
                assert "initialPeer" not in result and not packets, (label, result, packets)
                expected_counts = {} if label == "quic-conflict" else {
                    "primary4": 2 if label in EARLY_FOLLOWUP else 1}
                if mode == "candidate" and label == "quic-dead":
                    expected_counts["backup4"] = 1
            assert delta == expected_counts, (label, delta, expected_counts, LOG.read_text())
            status = diagnostics()
            new_events = [row for row in status.get("recentPathEvents", []) if row["id"] not in before_events]
            new_dials = [row for row in status.get("recentDirectDials", [])
                         if row["connectionId"] not in before_dials]
            reports = []
            if mode == "candidate" and label not in ("quic-conflict", "udp-one-way"):
                assert len(new_dials) == 1, (label, new_dials)
                dial = new_dials[0]
                assert dial["transport"] == "udp"
                expected_candidates = 1 if label == "literal" else len(NAMES[label])
                assert dial["candidateCount"] == expected_candidates, dial
                assert dial["attemptCount"] == min(expected_candidates, 2), dial
                assert [row["index"] for row in dial["attempts"]] == list(range(1, dial["attemptCount"] + 1))
                assert dial["attempts"][0]["trigger"] == "primary", dial
                if dial["attemptCount"] == 2:
                    assert dial["attempts"][1]["trigger"] == "staggered", dial
                    assert [row["family"] for row in dial["attempts"]] == [
                        "ipv4", "ipv6" if label == "quic-strict" else "ipv4"], dial
                if backup:
                    assert dial["result"] == "backup" and dial["winner"] == 2
                    assert [row["result"] for row in dial["attempts"]] == ["cancelled", "connected"]
                elif label == "quic-slow":
                    assert dial["result"] == "primary" and dial["winner"] == 1
                    assert [row["result"] for row in dial["attempts"]] == ["connected", "cancelled"]
                elif label in ("quic-dead", "literal"):
                    assert dial["result"] == "timeout" and dial.get("winner") is None
                    assert all(row["result"] == "timeout" for row in dial["attempts"])
                    assert any(row.get("kind") == "udp-error" and row.get("reason") == "timeout" and
                               row.get("connectionId") == dial["connectionId"] for row in new_events), (label, new_events, dial)
                else:
                    assert dial["result"] == "primary" and dial["winner"] == 1
                    assert dial["attempts"][0]["result"] == "connected"
                reports = verify_logs(label, status["instance"], dial)
            if label == "quic-conflict":
                assert not new_dials, (label, new_dials)
                assert any(row.get("kind") == "udp-error" and row.get("phase") == "policy-dns" and
                           row.get("reason") == "permission-denied" for row in new_events), (label, new_events)
            elif not expected_success and label != "udp-one-way":
                assert any(row.get("kind") == "udp-error" and row.get("connectionId")
                           for row in new_events), (label, new_events)
            case = {"result": result, "udpCounters": delta, "originPackets": packets,
                    "recentPathEvents": new_events, "recentDirectDials": new_dials,
                    "worldDirectLogs": reports}
            evidence["cases"][label] = case
        evidence["coreStdoutSha256"] = hashlib.sha256(LOG.read_bytes()).hexdigest()
        print("WORLD-DIRECT-UDP-EVIDENCE " + json.dumps(evidence))


if __name__ == "__main__":
    action = sys.argv[1]
    if action == "dns":
        serve_dns()
    elif action == "origin":
        serve_origin(sys.argv[2])
    elif action == "client":
        udp_client(sys.argv[2])
    else:
        run(action)
