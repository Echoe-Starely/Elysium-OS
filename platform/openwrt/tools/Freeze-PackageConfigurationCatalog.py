"""Freeze bounded configuration declarations from exact authenticated APK bytes.

Use the existing sealed metadata/ADBd reader; never extract or execute packages.
This compiled metadata is diagnostic input, never configuration write authority.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path


def digest(data):
    return hashlib.sha256(data).hexdigest()


def declarations(body, files, relative, fingerprint):
    assert len(body) <= 65536 and b"\r" not in body
    assert not body or body.endswith(b"\n")
    rows, seen = [], set()
    for line in body.decode("utf-8").splitlines():
        columns = line.split(" ")
        assert len(columns) == 2 and columns[0].startswith("/")
        path, expected = columns[0][1:], columns[1]
        assert relative(path) and fingerprint(expected) and path not in seen
        seen.add(path)
        target = files.get(path)
        assert target and target["kind"] == "file" and target["sha256"] == expected
        rows.append((path, expected))
        assert len(rows) <= 1024
    return rows


def generate(root, cache, tools):
    def module(name, file):
        spec = importlib.util.spec_from_file_location(name, file)
        value = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(value)
        return value

    reader = module("elysium_existing_init_reader", Path(__file__).with_name("Freeze-PackageInitCatalog.py"))
    payload_reader = module("elysium_existing_payload_reader", Path(__file__).with_name("Freeze-PackagePayloadCatalog.py"))
    artifacts_bytes = (root / "platform/openwrt/profiles/multi-uplink-artifacts.json").read_bytes()
    payload_bytes = (root / "platform/openwrt/profiles/multi-uplink-payload-catalog.json").read_bytes()
    artifacts, payload = json.loads(artifacts_bytes), json.loads(payload_bytes)
    expected_tools = json.loads((root / "platform/openwrt/profiles/multi-uplink-script-catalog.json").read_bytes())["tools"]
    assert len(expected_tools) == 5
    for name, expected in expected_tools.items():
        assert digest((tools / name).read_bytes()) == expected
    assert len(artifacts["artifacts"]) == len(payload["packages"])
    packages = []
    for artifact, package in zip(artifacts["artifacts"], payload["packages"]):
        assert (artifact["name"], artifact["version"], artifact["sha256"]) == (
            package["name"], package["version"], package["artifactSha256"])
        name = artifact["filename"]
        assert Path(name).name == name and 0 < artifact["bytes"] <= 32 * 1024 * 1024
        source = cache / name
        before = source.stat()
        with source.open("rb") as file:
            data = file.read(artifact["bytes"] + 1)
        assert len(data) == artifact["bytes"] and digest(data) == artifact["sha256"]
        metadata = reader.metadata_from_snapshot(data, tools)
        assert (metadata["info"]["name"], metadata["info"]["version"]) == (artifact["name"], artifact["version"])
        files = {f["path"]: f for f in package["files"]}
        path = "lib/apk/packages/" + artifact["name"] + ".conffiles_static"
        target, declaration = files.get(path), None
        if target is not None:
            assert target["kind"] == "file" and target["bytes"] <= 65536
            blocks, positions = reader.data_blocks(data), []
            for i, directory in enumerate(metadata.get("paths", []), 1):
                for j, entry in enumerate(directory.get("files", []), 1):
                    candidate = (directory.get("name", "") + "/" if directory.get("name", "") else "") + entry["name"]
                    if candidate == path:
                        positions.append((i, j))
            assert len(positions) == 1
            body = blocks.get(positions[0], b"")
            assert len(body) == target["bytes"] and digest(body) == target["sha256"]
            declarations(body, files, payload_reader.relative, payload_reader.fingerprint)
            declaration = {"path": path, "bytes": len(body), "sha256": digest(body), "body": body.decode("utf-8")}
        after = source.stat()
        assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        with source.open("rb") as file:
            assert digest(file.read(artifact["bytes"] + 1)) == artifact["sha256"]
        packages.append({"name": artifact["name"], "version": artifact["version"], "artifactSha256": artifact["sha256"], "declaration": declaration})
    for name, expected in expected_tools.items():
        assert digest((tools / name).read_bytes()) == expected
    assert artifacts_bytes == (root / "platform/openwrt/profiles/multi-uplink-artifacts.json").read_bytes()
    assert payload_bytes == (root / "platform/openwrt/profiles/multi-uplink-payload-catalog.json").read_bytes()
    result = {"schemaVersion": 1, "scope": "frozenArtifactConfigurationDeclarationsOnly", "artifactCatalogSha256": digest(artifacts_bytes), "payloadCatalogSha256": digest(payload_bytes), "packages": packages}
    encoded = (json.dumps(result, indent=2, ensure_ascii=False) + "\n").encode()
    assert len(encoded) <= 1024 * 1024
    return encoded


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--tools", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    encoded = generate(root, args.artifacts.resolve(strict=True), args.tools.resolve(strict=True))
    output = root / "platform/openwrt/profiles/multi-uplink-configuration-catalog.json"
    if args.check:
        assert output.read_bytes() == encoded, "frozen configuration catalog differs"
    else:
        temporary = output.with_suffix(".json.new")
        with temporary.open("xb") as file:
            file.write(encoded)
            file.flush()
            os.fsync(file.fileno())
        temporary.replace(output)
    result = json.loads(encoded)
    print(json.dumps({"status": "PASS", "packages": len(result["packages"]), "declarationFiles": sum(p["declaration"] is not None for p in result["packages"]), "bytes": len(encoded), "scriptsExecuted": False}))


if __name__ == "__main__":
    main()
