"""Derive reviewed payload metadata from exact offline frozen APK artifacts.

Only the existing authenticated-byte and sealed adbdump/ADBd reader is used.
No package is extracted or installed and no package script is executed. The
output is compiled source data, never downloaded runtime policy or authority.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import unicodedata


def digest(data):
    return hashlib.sha256(data).hexdigest()


def relative(value):
    return (isinstance(value, str) and 0 < len(value.encode()) <= 4096
            and "\\" not in value
            and not any(unicodedata.category(c) == "Cc" for c in value)
            and all(part not in ("", ".", "..") and len(part.encode()) <= 255
                    for part in value.split("/")))


def fingerprint(value):
    return (isinstance(value, str) and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


def catalog(artifacts, cache, tools, reader):
    packages = []
    identities = set()
    for artifact in artifacts["artifacts"]:
        name = artifact["filename"]
        assert Path(name).name == name and name.endswith(".apk")
        assert 0 < artifact["bytes"] <= 32 * 1024 * 1024
        identity = (artifact["name"], artifact["version"])
        assert identity not in identities
        identities.add(identity)
        path = cache / name
        before = path.stat()
        with path.open("rb") as source:
            data = source.read(artifact["bytes"] + 1)
        assert len(data) == artifact["bytes"] and digest(data) == artifact["sha256"], name
        metadata = reader.metadata_from_snapshot(data, tools)
        assert (metadata["info"]["name"], metadata["info"]["version"]) == identity
        bodies = reader.data_blocks(data)
        expected_bodies = set()
        files, directories, seen, directory_paths = [], [], set(), set()
        for directory_index, directory in enumerate(metadata.get("paths", []), 1):
            acl = directory["acl"]
            assert acl == {"mode": 0o755, "user": "root", "group": "root"}
            parent = directory.get("name", "")
            if parent:
                assert relative(parent) and parent not in seen
                seen.add(parent)
                directory_paths.add(parent)
                directories.append({"path": parent, "mode": acl["mode"]})
            for file_index, entry in enumerate(directory.get("files", []), 1):
                leaf = entry["name"]
                assert relative(leaf) and "/" not in leaf
                target = parent + "/" + leaf if parent else leaf
                assert relative(target) and target not in seen
                seen.add(target)
                acl = entry["acl"]
                assert acl["user"] == acl["group"] == "root"
                assert isinstance(acl["mode"], int) and not isinstance(acl["mode"], bool)
                assert 0 <= acl["mode"] <= 0o7777
                assert isinstance(entry["mtime"], int) and 0 <= entry["mtime"] <= 0x7FFFFFFFFFFFFFFF
                file = {"path": target, "mode": acl["mode"], "mtime": entry["mtime"]}
                key = (directory_index, file_index)
                if "target" in entry:
                    encoded = entry["target"]
                    assert isinstance(encoded, str) and 6 <= len(encoded) <= 8196
                    assert len(encoded) % 2 == 0 and encoded[:4].lower() == "00a0"
                    assert key not in bodies and acl["mode"] == 0o777
                    link = bytes.fromhex(encoded[4:])
                    assert 0 < len(link) <= 4096 and b"\0" not in link
                    file.update(kind="symlink", targetHex=link.hex())
                else:
                    size, expected = entry["size"], entry["hash"]
                    assert isinstance(size, int) and not isinstance(size, bool) and 0 <= size <= 16 * 1024 * 1024
                    assert fingerprint(expected)
                    if key in bodies:
                        expected_bodies.add(key)
                        body = bodies[key]
                    else:
                        # Empty regular files need not have an ADB data block.
                        assert size == 0 and expected == digest(b"")
                        body = b""
                    assert len(body) == size and digest(body) == expected
                    file.update(kind="file", bytes=size, sha256=expected)
                files.append(file)
        assert expected_bodies == set(bodies), "unmapped artifact body"
        file_paths = {f["path"] for f in files}
        for target in seen:
            ancestor = target
            while "/" in ancestor:
                ancestor = ancestor.rsplit("/", 1)[0]
                directory_paths.add(ancestor)
        assert not file_paths & directory_paths, "file or symlink used as a parent"
        assert len(file_paths) + len(directory_paths) <= 16384
        assert sum(len(p.encode()) for p in file_paths | directory_paths) <= 8 * 1024 * 1024
        assert sum(f.get("bytes", 0) for f in files) <= 64 * 1024 * 1024
        after = path.stat()
        assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
        with path.open("rb") as source:
            observed = source.read(artifact["bytes"] + 1)
        assert len(observed) == artifact["bytes"] and digest(observed) == artifact["sha256"]
        packages.append({"name": artifact["name"], "version": artifact["version"],
                         "artifactSha256": artifact["sha256"],
                         "directories": sorted(directories, key=lambda d: d["path"]),
                         "files": sorted(files, key=lambda f: f["path"])})
    return packages


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--tools", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    cache, tools = args.artifacts.resolve(strict=True), args.tools.resolve(strict=True)
    source = root / "platform/openwrt/profiles/multi-uplink-artifacts.json"
    source_bytes = source.read_bytes()
    artifacts = json.loads(source_bytes)
    expected = json.loads((root / "platform/openwrt/profiles/multi-uplink-script-catalog.json").read_bytes())["tools"]
    assert len(expected) == 5
    for name, wanted in expected.items():
        assert fingerprint(wanted) and digest((tools / name).read_bytes()) == wanted
    reader_path = Path(__file__).with_name("Freeze-PackageInitCatalog.py")
    spec = importlib.util.spec_from_file_location("elysium_existing_init_freezer", reader_path)
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    packages = catalog(artifacts, cache, tools, reader)
    assert source.read_bytes() == source_bytes
    for name, wanted in expected.items():
        assert digest((tools / name).read_bytes()) == wanted
    result = {"schemaVersion": 1, "scope": "frozenArtifactPayloadMetadataOnly",
              "artifactCatalogSha256": digest(json.dumps(artifacts, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()),
              "packages": packages}
    encoded = (json.dumps(result, indent=2, ensure_ascii=False) + "\n").encode()
    assert len(encoded) <= 8 * 1024 * 1024
    output = root / "platform/openwrt/profiles/multi-uplink-payload-catalog.json"
    if args.check:
        assert output.read_bytes() == encoded, "frozen payload catalog differs"
    else:
        temporary = output.with_suffix(".json.new")
        with temporary.open("xb") as file:
            file.write(encoded)
            file.flush()
            os.fsync(file.fileno())
        temporary.replace(output)
    print(f"PASS {len(packages)} exact frozen artifacts; {sum(len(p['files']) for p in packages)} payload files; no extraction or scripts")


if __name__ == "__main__":
    main()
