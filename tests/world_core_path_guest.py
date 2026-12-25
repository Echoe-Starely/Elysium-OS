"""Traffic-driven route attribution checks inside the NIC-less chain guest."""
import json
from pathlib import Path
import re
import socket
import ssl
import struct
import sys
import time

import lab
import web


def status():
    return json.loads(web.ctl("status"))


def one_event(kind, phase, trigger):
    previous = {e["id"] for e in status()["diagnostics"]["recentPathEvents"]}
    trigger()
    found = []
    def collect():
        found[:] = [e for e in status()["diagnostics"]["recentPathEvents"]
                    if e["id"] not in previous and e["kind"] == kind and e["phase"] == phase]
        return bool(found)
    web.wait(collect, 10, f"{kind} during {phase}")
    assert len(found) == 1, found
    event = found[0]
    assert set(event) <= {"id", "ageMs", "kind", "ingress", "phase", "reason", "path", "connectionId"}
    for value in ("front", "landing"):
        if value in event["path"]:
            assert re.fullmatch(r"n[0-9a-f]{16}", event["path"][value])
    return event


def held_connection():
    ctx = ssl.create_default_context(cafile="/ca.pem")
    stream = ctx.wrap_socket(socket.create_connection(("prime.world.test", 443), timeout=8),
                             server_hostname="prime.world.test")
    stream.sendall(b"GET /warm.html HTTP/1.1\r\nHost: prime.world.test\r\n\r\n")
    assert b"200 OK" in stream.recv(1024)
    Path("/tmp/path-held").touch()
    web.wait(Path("/tmp/path-reset").exists, 20, "selection changed")
    with socket.socket(fileno=stream.detach()) as raw:
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))


def direct_reset():
    with socket.socket() as server, socket.create_connection(("127.0.0.1", 18100), timeout=4) as client:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(4)
        client.sendall(b"\x05\x01\x00")
        assert client.recv(2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", server.getsockname()[1]))
        remote, _ = server.accept()
        remote.settimeout(5)
        try:
            assert client.recv(10)[:2] == b"\x05\x00"
            client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            client.close()
            remote.recv(1)
        finally:
            remote.close()


def datagram(host="warm-cap.world.test"):
    with socket.socket(type=socket.SOCK_DGRAM) as client:
        client.sendto(b"fixture", (host, 443))


def run(stack, proto):
    base = json.loads(Path(f"/tmp/{proto}-pass.json").read_text())
    front, landing = base["proxies"]
    base["proxies"] = [dict(front, name="Front A"), dict(front, name="Front B"),
                       dict(front, name="Front TCP", udp=False),
                       {**landing, "name":"Landing A", "dialer-proxy":"Front A"},
                       {**landing, "name":"Landing B", "dialer-proxy":"Front B", "udp":False}]
    base["proxy-groups"][0]["proxies"] = ["Landing A", "Landing B", "Front TCP"]
    managed = json.loads(Path("/tmp/managed").read_text())
    first = Path("/tmp/path-primary.json")
    first.write_text(json.dumps(base))
    managed.update(profiles={"primary":str(first),"other":str(first)}, active="primary")
    config = Path("/tmp/path-managed.json")
    config.write_text(json.dumps(managed))
    proc = web.spawn(stack, "/world-core", str(config), label="attribution-core")
    web.wait(Path(lab.SOCKET).exists, 8, "controller", proc)
    current = status()
    ids = current["diagnosticNodeIds"]
    assert len(set(ids.values())) == 5, ids
    client = web.spawn(stack, *web.ns("client", sys.executable, "/paths.py", "hold"), label="held-client")
    web.wait(Path("/tmp/path-held").exists, 10, "old proxy stream received origin response", client)
    active = [c for c in json.loads(web.ctl("connections"))["connections"]
              if c["network"] == "tcp" and "Landing A" in c["chain"]]
    assert len(active) == 1
    web.ctl("select", "route", "Landing B")
    events = []
    def check(event, path, reason, ingress):
        assert event["path"] == path and event["reason"] == reason and event["ingress"] == ingress, event
        events.append(event)
        print("PATH_CHECK", event["kind"], event["phase"], reason, path["kind"], flush=True)
    prior = one_event("tcp-reset", "relay", Path("/tmp/path-reset").touch)
    check(prior, {"kind":"chain","front":ids["Front A"],"landing":ids["Landing A"]},
          "connection-reset", "transparentTcp")
    assert prior["connectionId"] == active[0]["id"]
    def udp(host="warm-cap.world.test"):
        lab.run(*web.ns("client", sys.executable, "/paths.py", "udp", host))
    associations = lambda: sum(json.loads(line)[0] == "associate" for line in lab.EVENTS.read_text().splitlines())
    before = associations()
    check(one_event("udp-error", "udp-route", udp),
          {"kind":"chain","front":ids["Front B"],"landing":ids["Landing B"]},
          "landing-udp-disabled", "transparentUdp")
    assert associations() == before
    web.ctl("select", "route", "Landing A")
    Path("/tmp/udp-mode").write_text("reject")
    check(one_event("udp-error", "socks-associate", udp),
          {"kind":"chain","front":ids["Front A"],"landing":ids["Landing A"]},
          "associate-rejected", "transparentUdp")
    assert associations() == before + 1
    web.ctl("select", "route", "Front TCP")
    check(one_event("udp-error", "udp-route", udp), {"kind":"single","front":ids["Front TCP"]},
          "front-udp-disabled", "transparentUdp")
    check(one_event("udp-error", "fake-ip", lambda: udp("198.19.255.250")),
          {"kind":"unselected"}, "permission-denied", "transparentUdp")
    web.ctl("mode", "direct")
    check(one_event("tcp-reset", "relay", direct_reset), {"kind":"direct"}, "connection-reset", "socks")
    web.ctl("apply", "other")
    final = status()
    assert set(ids.values()).isdisjoint(final["diagnosticNodeIds"].values())
    assert {e["id"] for e in events} <= {e["id"] for e in final["diagnostics"]["recentPathEvents"]}
    # A burst of failed LAN packets cannot create per-address rows outside the bounded ring.
    lab.run(*web.ns("client", sys.executable, "/paths.py", "burst"))
    web.wait(lambda: len(status()["diagnostics"]["recentPathEvents"]) == 64, 5, "bounded history filled")
    burst = status()["diagnostics"]["recentPathEvents"]
    numbers = [int(e["id"]) for e in burst]
    assert len(numbers) == 64 and numbers == list(range(numbers[0], numbers[0] - 64, -1))
    assert all(e["path"] == {"kind":"unselected"} and e["phase"] == "fake-ip" for e in burst)
    print("CHAIN_PATH", json.dumps({"events":events, "udp_associations":1, "old_connection_id":active[0]["id"],
          "changed_profile_uses_distinct_ids":True, "burst_history_rows":len(burst)}), flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "hold":
        held_connection()
    elif sys.argv[1] == "udp":
        datagram(sys.argv[2])
    elif sys.argv[1] == "burst":
        for i in range(80):
            datagram("198.19.255." + str(i + 10))
            time.sleep(.004)
