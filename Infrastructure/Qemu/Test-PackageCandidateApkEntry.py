"""Real product entry refusals outside the admitted candidate; no package writes."""
import hashlib
import json
import os
import subprocess
import sys

if sys.platform != "linux" or len(sys.argv) != 2:
    raise SystemExit("usage: Linux python3 Test-PackageCandidateApkEntry.py PRODUCT_ELF")
binary = os.path.realpath(sys.argv[1])
checks = []
for name, arguments, forged in [
    ("missing-isolation", [], False),
    ("forged-instroot", [], True),
    ("extra-arguments", ["/etc/config/network"], True),
]:
    environment = dict(os.environ)
    environment.pop("IPKG_INSTROOT", None)
    if forged:
        environment["IPKG_INSTROOT"] = "/"
    result = subprocess.run([binary, "--package-candidate-apk", *arguments],
                            env=environment, capture_output=True, timeout=5)
    expected = b"internal protocol required" if arguments else b"internal isolated candidate APK context required"
    assert result.returncode == 2 and not result.stdout and expected in result.stderr, (name, result)
    checks.append(name)
with open(binary, "rb") as product:
    digest = hashlib.sha256(product.read()).hexdigest()
print(json.dumps({"status": "PASS", "checks": checks, "checkCount": len(checks),
                  "productSha256": digest, "candidateContextNotForged": True}))
