"""Offline developer tool: derive hook digests from exact frozen APK artifacts.

Runs adbdump only, never extracts a package or runs its scripts. The tool directory
must contain the trusted frozen OpenWrt APK and its musl/dependency closure.
The generated catalog is reviewed source, not a runtime download or input.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--tools", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    source = root / "platform/openwrt/profiles/multi-uplink-artifacts.json"
    output = root / "platform/openwrt/profiles/multi-uplink-script-catalog.json"
    tools = args.tools.resolve(strict=True)
    cache = args.artifacts.resolve(strict=True)
    packages = []
    artifact_catalog = json.loads(source.read_bytes())
    for artifact in artifact_catalog["artifacts"]:
        filename = artifact["filename"]
        assert Path(filename).name == filename and filename.endswith(".apk")
        path = cache / filename
        before = path.read_bytes()
        assert len(before) == artifact["bytes"] and digest(before) == artifact["sha256"], filename
        completed = subprocess.run(
            [str(tools / "libc.so"), "--library-path", str(tools), str(tools / "apk"),
             "--no-network", "--no-cache", "--repositories-file", "/dev/null",
             "adbdump", "--format", "json", str(path)],
            env={"LC_ALL": "C"}, stdin=subprocess.DEVNULL, capture_output=True,
            timeout=10, check=True,
        )
        assert not completed.stderr and len(completed.stdout) <= 256 * 1024, filename
        assert path.read_bytes() == before, filename
        metadata = json.loads(completed.stdout)
        assert (metadata["info"]["name"], metadata["info"]["version"]) == (artifact["name"], artifact["version"])
        hooks = []
        for kind, text in sorted(metadata.get("scripts", {}).items()):
            assert kind in ("pre-install", "post-install", "pre-upgrade", "post-upgrade", "pre-deinstall", "post-deinstall", "trigger")
            body = text.encode("utf-8")
            assert len(body) <= 1024 * 1024 and b"\0" not in body
            hooks.append({"kind": kind, "bytes": len(body), "sha256": digest(body)})
        packages.append({"name": artifact["name"], "version": artifact["version"],
                         "artifactSha256": artifact["sha256"], "hooks": hooks,
                         "triggers": metadata.get("triggers", [])})
    result = {"schemaVersion": 1, "scope": "frozenArtifactScriptDigestsOnly",
              "artifactCatalogSha256": digest(json.dumps(artifact_catalog, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()),
              "tools": {name: digest((tools / name).read_bytes()) for name in
                        ("apk", "libc.so", "libmbedcrypto.so.16", "libz.so.1", "libgcc_s.so.1")},
              "packages": packages}
    encoded = (json.dumps(result, indent=2, ensure_ascii=False) + "\n").encode()
    if args.check:
        assert output.read_bytes() == encoded, "frozen script catalog differs"
    else:
        temporary = output.with_suffix(".json.new")
        with temporary.open("xb") as file:
            file.write(encoded)
            file.flush()
            os.fsync(file.fileno())
        temporary.replace(output)
    print(f"PASS {len(packages)} exact frozen artifacts; {sum(len(p['hooks']) for p in packages)} hook digests; no scripts executed")


if __name__ == "__main__":
    main()
