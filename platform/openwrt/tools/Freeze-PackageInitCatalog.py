"""Derive reviewed init bodies from exact offline frozen APKs, without executing scripts.

The trusted APK only emits metadata. Data bodies are read in memory from bounded
ADBd streams, never extracted to their package paths. This is source generation,
not a runtime catalog download or execution permission.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import zlib


def digest(data):
    return hashlib.sha256(data).hexdigest()


def data_blocks(data):
    assert data[:4] == b"ADBd", "unsupported frozen APK compression"
    decoder = zlib.decompressobj(-15)
    raw = decoder.decompress(data[4:], 32 * 1024 * 1024 + 1)
    assert len(raw) <= 32 * 1024 * 1024 and decoder.eof
    assert not decoder.unused_data and not decoder.unconsumed_tail
    assert raw[:8] == b"ADB." + struct.pack("<I", 0x676B6370)
    offset = 8
    blocks = []
    bodies = {}
    while offset < len(raw):
        assert offset + 4 <= len(raw)
        header = struct.unpack_from("<I", raw, offset)[0]
        kind, size = header >> 30, header & 0x3FFFFFFF
        assert kind in (0, 1, 2) and size >= 4 and offset + size <= len(raw)
        end, padded = offset + size, offset + ((size + 7) & ~7)
        assert padded <= len(raw) and not any(raw[end:padded])
        payload = raw[offset + 4:end]
        blocks.append(kind)
        if kind == 2:
            assert len(payload) >= 8
            key = struct.unpack_from("<II", payload)
            assert key not in bodies
            bodies[key] = payload[8:]
        offset = padded
    assert offset == len(raw) and blocks[0] == 0
    assert all(kind in (1, 2) for kind in blocks[1:])
    if 2 in blocks:
        assert all(kind == 2 for kind in blocks[blocks.index(2):])
    return bodies


def metadata_from_snapshot(data, tools):
    fd = os.memfd_create("elysium-init-catalog-artifact", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    with os.fdopen(fd, "w+b") as snapshot:
        snapshot.write(data)
        snapshot.flush()
        seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
        assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) == seals
        completed = subprocess.run(
            [str(tools / "libc.so"), "--library-path", str(tools), str(tools / "apk"),
             "--no-network", "--no-cache", "--repositories-file", "/dev/null",
             "adbdump", "--format", "json", f"/proc/self/fd/{fd}"],
            env={"LC_ALL": "C"}, stdin=subprocess.DEVNULL, capture_output=True,
            timeout=10, check=True, pass_fds=(fd,),
        )
    assert not completed.stderr and len(completed.stdout) <= 256 * 1024
    return json.loads(completed.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--tools", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[3]
    source = root / "platform/openwrt/profiles/multi-uplink-artifacts.json"
    output = root / "platform/openwrt/profiles/multi-uplink-init-catalog.json"
    cache, tools = args.artifacts.resolve(strict=True), args.tools.resolve(strict=True)
    artifacts = json.loads(source.read_bytes())
    tool_hashes = json.loads((root / "platform/openwrt/profiles/multi-uplink-script-catalog.json").read_bytes())["tools"]
    for name, expected in tool_hashes.items():
        assert digest((tools / name).read_bytes()) == expected, name
    packages = []
    total = 0
    for artifact in artifacts["artifacts"]:
        filename = artifact["filename"]
        assert Path(filename).name == filename and filename.endswith(".apk")
        path = cache / filename
        assert 0 < artifact["bytes"] <= 32 * 1024 * 1024
        with path.open("rb") as source_file:
            data = source_file.read(artifact["bytes"] + 1)
        assert len(data) == artifact["bytes"] and digest(data) == artifact["sha256"], filename
        metadata = metadata_from_snapshot(data, tools)
        assert (metadata["info"]["name"], metadata["info"]["version"]) == (artifact["name"], artifact["version"])
        selected = []
        for path_index, directory in enumerate(metadata.get("paths", []), 1):
            directory_name = directory.get("name", "")
            assert not directory_name.startswith("etc/init.d/"), "nested init directory unsupported"
            library = artifact["name"] == "mwan3" and artifact["version"] == "2.12.0-r3" and directory_name == "lib/mwan3"
            if directory_name != "etc/init.d" and not library:
                continue
            for file_index, file in enumerate(directory.get("files", []), 1):
                name = file["name"]
                if library and name not in ("common.sh", "mwan3.sh"):
                    continue
                mode = 0o644 if library else 0o755
                assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name)
                assert "target" not in file
                assert file["acl"] == {"mode": mode, "user": "root", "group": "root"}
                selected.append(((path_index, file_index), file, "/" + directory_name + "/" + name, mode))
        files = []
        if selected:
            bodies = data_blocks(data)
            for key, file, destination, mode in selected:
                body = bodies[key]
                assert 0 < len(body) <= 65536 and len(body) == file["size"]
                assert digest(body) == file["hash"] and b"\0" not in body
                assert body.startswith(b"#!/bin/sh /etc/rc.common\n" if mode == 0o755 else b"#!/bin/sh\n")
                files.append({"path": destination, "mode": mode,
                              "bytes": len(body), "sha256": digest(body), "body": body.decode("utf-8")})
                total += len(body)
        assert len(files) <= 16 and total <= 256 * 1024
        packages.append({"name": artifact["name"], "version": artifact["version"],
                         "artifactSha256": artifact["sha256"], "files": files})
    result = {"schemaVersion": 2, "scope": "frozenArtifactInitAndReviewedMwan3ShellBodiesOnly",
              "artifactCatalogSha256": digest(json.dumps(artifacts, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()),
              "packages": packages}
    encoded = (json.dumps(result, indent=2, ensure_ascii=False) + "\n").encode()
    if args.check:
        assert output.read_bytes() == encoded, "frozen init catalog differs"
    else:
        temporary = output.with_suffix(".json.new")
        with temporary.open("xb") as file:
            file.write(encoded)
            file.flush()
            os.fsync(file.fileno())
        temporary.replace(output)
    print(f"PASS {len(packages)} exact frozen artifacts; {sum(len(p['files']) for p in packages)} init/reviewed shell bodies / {total} bytes; no scripts executed")


if __name__ == "__main__":
    main()
