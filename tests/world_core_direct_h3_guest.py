"""Verify authenticated HTTP/3 after direct UDP address fallback in the QEMU lab."""
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

import lab
import udp_suite as suite


def run():
    suite.configure()
    document_root = Path("/tmp/h3-site")
    document_root.mkdir()
    payload = bytes(i % 251 for i in range(256 * 1024))
    page = document_root / "index.html"
    page.write_bytes(payload)
    results = {}
    with ExitStack() as stack:
        def start(*args, **kwargs):
            child = subprocess.Popen(args, **kwargs)
            stack.callback(lab.kill, child)
            return child

        start(sys.executable, "/udp_suite.py", "dns")
        origins = {}
        for addr in (suite.GOOD4, suite.GOOD6):
            authority = f"[{addr}]:443" if ":" in addr else f"{addr}:443"
            log = Path(f"/tmp/h3-origin-{addr}.log")
            child = start("ip", "netns", "exec", "peer", "/h3-origin", authority,
                          "/server.pem", "/server.key", str(document_root),
                          stdout=stack.enter_context(log.open("w")), stderr=subprocess.STDOUT)
            origins[addr] = child, log
        core_log = stack.enter_context(suite.LOG.open("w"))
        core = start("/world-core", "/tmp/bootstrap.json", stdout=core_log, stderr=core_log)
        lab.wait_for(lambda: (Path(lab.SOCKET).exists() and Path("/tmp/dns-ready").exists())
                     or core.poll() is not None, "core and DNS")
        assert core.poll() is None, suite.LOG.read_text()
        lab.run("sh", "/transparent.sh", "system-start", "lan0", "18101", "18153")
        for label, winner in (("quic", suite.GOOD4), ("quic-strict", suite.GOOD6)):
            child, log = origins[winner]
            assert child.poll() is None, log.read_text()
            before = suite.counts()
            dials = {row["connectionId"] for row in suite.diagnostics().get("recentDirectDials", [])}
            process = subprocess.run(("ip", "netns", "exec", "client", sys.executable,
                                      __file__, "client", label, str(page)),
                                     capture_output=True, text=True, timeout=12)
            assert process.returncode == 0, (label, process.stdout, process.stderr,
                                              log.read_text(), suite.LOG.read_text())
            response = re.search(r"H3_RESPONSE status=(\d+) bytes=(\d+) handshake_ms=(\d+) elapsed_ms=(\d+)",
                                 process.stdout)
            assert response, process.stdout
            after = suite.counts()
            delta = {key: after[key] - before[key] for key in before if after[key] != before[key]}
            assert set(delta) == {"primary4", suite.LABELS[winner]}, (label, delta)
            assert delta["primary4"] == 1 and delta[suite.LABELS[winner]] >= 2, (label, delta)
            recent = [row for row in suite.diagnostics().get("recentDirectDials", [])
                      if row["connectionId"] not in dials]
            assert len(recent) == 1, (label, recent)
            dial = recent[0]
            assert dial["transport"] == "udp" and dial["result"] == "backup" and dial["winner"] == 2
            origins_seen = log.read_text().splitlines()
            assert len(origins_seen) == 1 and origins_seen[0].startswith("QUIC "), origins_seen
            status, size, handshake_ms, elapsed_ms = map(int, response.groups())
            assert (status, size) == (200, len(payload))
            results[label] = {
                "httpStatus": status, "bodyBytes": size,
                "bodySha256": hashlib.sha256(payload).hexdigest(),
                "handshakeMs": handshake_ms, "elapsedMs": elapsed_ms,
                "udpCounters": delta, "originQuicConnections": len(origins_seen),
                "recentDirectDial": dial,
            }
        print("WORLD-DIRECT-H3-EVIDENCE " + json.dumps(results))


if __name__ == "__main__":
    if sys.argv[1] == "client":
        label, page = sys.argv[2:]
        host = f"{label}.cdn.test"
        peer = suite.fake_address(host)
        sys.exit(subprocess.call(("/h3-client", f"{peer}:443", host, "/ca.pem", page)))
    run()
