"""Linux process tests for the internal product guardian protocol (no live admission)."""
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile

if sys.platform != "linux" or os.geteuid() != 0 or len(sys.argv) != 2:
    raise SystemExit("usage: Linux root python3 Test-PackageGuardianEntry.py PRODUCT_ELF")
binary = os.path.realpath(sys.argv[1])
plan = "a" * 64
checks = []


def reject(name, args, expected, fds=()):
    result = subprocess.run(
        [binary, "--package-guardian", *args],
        pass_fds=fds, capture_output=True, timeout=5,
    )
    assert result.returncode == 2 and expected.encode() in result.stderr and not result.stdout, (
        name, result.returncode, result.stdout, result.stderr
    )
    checks.append(name)


reject("missing-protocol", [], "internal guardian protocol required")
reject("standard-descriptors", [plan, "0", "1", "2", "3", "4", "5"], "invalid inherited descriptor")
reject("invalid-plan", ["bad", "3", "4", "5", "6", "7", "8"], "internal guardian protocol required")
reject("unavailable-descriptors", [plan, *map(str, range(2147483641, 2147483647))], "duplicate or unavailable")
reject("extra-protocol", [plan, *map(str, range(3, 10))], "internal guardian protocol required")
with tempfile.TemporaryFile() as item:
    reject("duplicate-descriptors", [plan, *([str(item.fileno())] * 6)],
           "duplicate or unavailable", (item.fileno(),))
files = [tempfile.TemporaryFile() for _ in range(6)]
try:
    for item in files:
        item.write(b"unchanged")
        item.flush()
    fds = tuple(item.fileno() for item in files)
    reject("ordinary-file-channel", [plan, *map(str, fds)],
           "guardian channel must be a Unix stream", fds)
    reject("signed-descriptor", [plan, "+" + str(fds[0]), *map(str, fds[1:])],
           "invalid inherited descriptor", fds)
    for item in files:
        item.seek(0)
        assert item.read() == b"unchanged"
    reject("noncanonical-descriptor", [plan, "0" + str(fds[0]), *map(str, fds[1:])],
           "invalid inherited descriptor", fds)
    for kind in [socket.SOCK_DGRAM, socket.SOCK_STREAM]:
        peer, channel = socket.socketpair(socket.AF_UNIX, kind)
        try:
            selected = (fds[0], channel.fileno(), *fds[2:])
            expected = ("guardian channel must be a Unix stream" if kind == socket.SOCK_DGRAM
                        else "ownership transport not sealed")
            reject("datagram-channel" if kind == socket.SOCK_DGRAM else "unsealed-transport",
                   [plan, *map(str, selected)], expected, selected)
            peer.setblocking(False)
            try:
                assert not peer.recv(1), "invalid transport sent readiness"
            except BlockingIOError:
                pass
        finally:
            peer.close()
            channel.close()
    inet = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        selected = (fds[0], inet.fileno(), *fds[2:])
        reject("non-unix-channel", [plan, *map(str, selected)],
               "guardian channel must be a Unix stream", selected)
    finally:
        inet.close()
finally:
    for item in files:
        item.close()
with open(binary, "rb") as product:
    digest = hashlib.sha256(product.read()).hexdigest()
print(json.dumps({"status": "PASS", "checks": checks, "checkCount": len(checks),
                  "productSha256": digest, "ordinaryFilesUnmodified": True,
                  "noReadinessOnInvalidTransport": True}))
