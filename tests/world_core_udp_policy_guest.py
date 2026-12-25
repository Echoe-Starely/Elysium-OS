"""Exercise policy DNS under UDP load in the NIC-less transparency guest."""
import asyncio
import json
import socket
import struct
import sys
import time
from pathlib import Path

import lab

ORIGIN = "192.0.2.33"
PORT = 9451
UPSTREAM = 18562
READY = "ready.udp-policy.test"
HOLD = Path("/tmp/udp-policy-gate")


def register(profiles):
    # The profile nameserver is private to the virtual router. Only LAN DNS
    # returns Fake IPs. The deferred upstream returns an independent peer address.
    doc = {"proxies": [{"name":"Unused","type":"trojan","server":"127.0.0.1","port":9,
                        "password":"test-only"}], "dns": {"enable": True, "ipv6": False,
           "nameserver": [f"127.0.0.1:{UPSTREAM}"]},
           "proxy-groups": [{"name": n, "type": "select", "proxies": ["DIRECT", "REJECT"]}
                            for n in ("AddressPolicy", "Unrelated")],
           "rules": [f"IP-CIDR,{ORIGIN}/32,AddressPolicy", "MATCH,REJECT"]}
    profiles["PolicyDNS"] = "/tmp/udp-policy.json"
    Path(profiles["PolicyDNS"]).write_text(json.dumps(doc))


async def serve(role):
    loop = asyncio.get_running_loop()

    class Peer(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, peer):
            if role == "site":
                lab.event("policy-site", data.decode(), peer[0])
                self.transport.sendto(data, peer)
                return
            pos, labels = 12, []
            while data[pos]:
                size = data[pos]
                labels.append(data[pos+1:pos+1+size].decode())
                pos += 1 + size
            name = ".".join(labels)
            assert data[pos+1:pos+5] == bytes.fromhex("00010001")
            lab.event("policy-dns", name, peer[0])
            response = (data[:2] + bytes.fromhex("81800001000100000000") + data[12:]
                        + bytes.fromhex("c00c00010001000000000004") + socket.inet_aton(ORIGIN))
            async def respond():
                while name.startswith("hold-") and HOLD.exists():
                    await asyncio.sleep(0.01)
                self.transport.sendto(response, peer)
            asyncio.create_task(respond())

    address = (ORIGIN, PORT) if role == "site" else ("127.0.0.1", UPSTREAM)
    tr, _ = await loop.create_datagram_endpoint(Peer, local_addr=address)
    try:
        Path(f"/tmp/udp-policy-{role}-ready").touch()
        await asyncio.Future()
    finally:
        tr.close()


def pressure():
    from dns_udp import dns_client, LAN
    # Obtain every Fake IP before starting the burst, including on a slow virtual CPU.
    fake = [dns_client(LAN[0], 53, f"hold-{i}.udp-policy.test", False) for i in range(72)]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for ip in fake:
            for _ in range(4):
                s.sendto(b"held", (ip, PORT))


def exercise(stack):
    from dns_udp import client, start, LAN
    lab.run("ip", "-n", "peer", "addr", "add", ORIGIN+"/32", "dev", "lo")
    lab.run("ip", "route", "add", ORIGIN+"/32", "via", "10.73.2.2")
    for role, ns in (("resolver", None), ("site", "peer")):
        start(stack, ns, sys.executable, __file__, role)
        lab.wait_for(Path(f"/tmp/udp-policy-{role}-ready").exists, "policy fixture")
    original = json.loads(lab.ctl("status"))["active"]
    lab.ctl("apply", "PolicyDNS")
    address = client("dns", LAN[0], "53", READY, "udp")
    assert address.startswith("198."), address
    client("udp", address, str(PORT))
    def queries():
        return [s for kind,s,_ in lab.records() if kind == "policy-dns"]
    def udp_id():
        return next(c["id"] for c in json.loads(lab.ctl("connections"))["connections"]
                    if c["network"]=="udp" and c["destination"] == f"{READY}:{PORT}")
    before = udp_id()
    lab.ctl("select", "Unrelated", "REJECT")
    client("udp", address, str(PORT))
    assert udp_id() == before and queries().count(READY) == 1
    HOLD.touch()
    try:
        lab.run("ip","netns","exec","client",sys.executable,__file__,"pressure")
        lab.wait_for(lambda: sum(q.startswith("hold-") for q in queries()) >= 64, "bounded DNS lookups")
        client("udp", ORIGIN, str(PORT))
        client("udp", address, str(PORT))
        pending_queries = [q for q in queries() if q.startswith("hold-")]
        assert len(pending_queries) == len(set(pending_queries)) == 64, pending_queries
        lab.ctl("select", "AddressPolicy", "REJECT")
    finally:
        HOLD.unlink(missing_ok=True)
    # The pending destinations and real IP still resolve, so any late dial
    # would reach the independent echo witness. Also resend on the old tuple.
    client("udp", address, str(PORT), should_pass=False)
    assert not any(kind=="policy-site" and payload=="held" for kind,payload,_ in lab.records())
    assert sum(kind=="policy-site" for kind,_,_ in lab.records()) == 4
    lab.ctl("apply", original)
    print("PASS UDP policy DNS: Fake IP pinned to echo peer, independent change retained flow, "
          "72 held tuples/4 packets each produced exactly 64 distinct pending lookups, "
          "unrelated UDP replied during saturation, revocation delivered zero late datagrams", flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "pressure":
        pressure()
    else:
        asyncio.run(serve(sys.argv[1]))
