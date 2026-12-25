"""Real fixed product processes reject malformed/unadmitted transports on Linux."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile

if sys.platform != "linux" or os.geteuid() != 0 or len(sys.argv) != 2:
    raise SystemExit("usage: Linux root python3 Test-PackageCandidateEntry.py PRODUCT_ELF")
binary = os.path.realpath(sys.argv[1])
plan = "a" * 64
checks = []


def reject(entry, name, args, expected, fds=()):
    # Poison normal server configuration: internal protocol refusal must happen
    # before server/auth startup, and cannot become an environment command hook.
    result = subprocess.run([binary, entry, *args], pass_fds=fds,
                            env={"ELYSIUMD_BIND": "invalid", "PATH": "/missing"},
                            capture_output=True, timeout=5)
    assert result.returncode == 2 and not result.stdout and expected.encode() in result.stderr, (
        entry, name, result.returncode, result.stdout, result.stderr)
    checks.append(entry + ":" + name)


for entry in ("--package-candidate-supervisor", "--package-candidate-worker"):
    reject(entry, "missing", [], "internal candidate entry protocol required")
    reject(entry, "legacy-four-handles", [plan, "3", "4", "5", "6"],
           "internal candidate entry protocol required")
    reject(entry, "extra", [plan, *map(str, range(3, 16))],
           "internal candidate entry protocol required")
    reject(entry, "invalid-plan", ["bad", *map(str, range(3, 15))],
           "internal ownership protocol required")
    reject(entry, "standard-descriptors", [plan, *map(str, range(12))],
           "invalid inherited descriptor")
    reject(entry, "unavailable", [plan, *map(str, range(2147483635, 2147483647))],
           "duplicate or unavailable")
    files = [tempfile.TemporaryFile() for _ in range(12)]
    try:
        for item in files:
            item.write(b"unchanged")
            item.flush()
        fds = tuple(item.fileno() for item in files)
        reject(entry, "duplicate", [plan, *([str(fds[0])] * 12)],
               "duplicate or unavailable", fds)
        for label, value in (("signed", "+" + str(fds[0])),
                             ("noncanonical", "0" + str(fds[0])),
                             ("overflow", "2147483648")):
            reject(entry, label, [plan, value, *map(str, fds[1:])],
                   "invalid inherited descriptor", fds)
        reject(entry, "ordinary-files", [plan, *map(str, fds)],
               "ownership transport not sealed", fds)
        for item in files:
            item.seek(0)
            assert item.read() == b"unchanged"
    finally:
        for item in files:
            item.close()
with open(binary, "rb") as product:
    digest = hashlib.sha256(product.read()).hexdigest()
print(json.dumps({"status": "PASS", "checks": checks, "checkCount": len(checks),
                  "productSha256": digest, "ordinaryFilesUnmodified": True,
                  "serverConfigurationNotConsumed": True}))
