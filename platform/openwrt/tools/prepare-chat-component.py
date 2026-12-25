#!/usr/bin/env python3
"""Copy the pinned upstream amd64 QQ image into a reproducible offline component."""
import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path


INDEX = "sha256:b101b8968cc31ae428ec0f8e117386e4ced7773b2d8226ed9f7ddfcec55f1b7e"
AMD64 = "sha256:69c5ca84ec226d658d0d5cd19997c6c89169da3206faa2948c2dc67d669b6406"
CONFIG = "sha256:045cb917c7d6f0147447eb272902a153f51e8cbdb1dc0e6df270ebd4253b4337"


def digest_name(digest):
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
        raise ValueError("Invalid OCI digest")
    return digest[7:]


def metadata(directory, digest):
    data = (directory / digest_name(digest)).read_bytes()
    if hashlib.sha256(data).hexdigest() != digest_name(digest):
        raise ValueError("Invalid OCI descriptor " + digest)
    return json.loads(data)


class CheckedReader:
    def __init__(self, file):
        self.file, self.hash = file, hashlib.sha256()

    def read(self, size):
        data = self.file.read(size)
        self.hash.update(data)
        return data


def header(name, size):
    info = tarfile.TarInfo(name)
    info.size, info.mode = size, 0o444
    return info


def add_json(tar, label, value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
    tar.addfile(header(label, len(data)), io.BytesIO(data))


def write_component(directory, output):
    index = metadata(directory, INDEX)
    entries = [ref for ref in index["manifests"] if ref["digest"] == AMD64
               and ref.get("platform", {}).get("architecture") == "amd64"
               and ref.get("platform", {}).get("os") == "linux"]
    if len(entries) != 1:
        raise ValueError("The upstream index does not contain the pinned Linux amd64 image")
    manifest = metadata(directory, AMD64)
    if manifest["config"]["digest"] != CONFIG or metadata(directory, CONFIG)["architecture"] != "amd64":
        raise ValueError("Unexpected QQ image configuration")
    layers = [layer["digest"] for layer in manifest["layers"]]
    folder = "blobs/sha256/"
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as tmp:
        temp = Path(tmp.name)
    try:
        with tarfile.open(temp, "w", format=tarfile.USTAR_FORMAT) as tar:
            add_json(tar, "oci-layout", {"imageLayoutVersion": "1.0.0"})
            add_json(tar, "index.json", {"schemaVersion": 2, "manifests": entries})
            # Classic Docker reads this list and identifies the image by the immutable config digest.
            add_json(tar, "manifest.json", [{"Config": folder + digest_name(CONFIG), "RepoTags": [],
                     "Layers": [folder + digest_name(layer) for layer in layers]}])
            for digest in sorted(set([INDEX, AMD64, CONFIG] + layers)):
                name = digest_name(digest)
                with (directory / name).open("rb") as file:
                    reader = CheckedReader(file)
                    tar.addfile(header(folder + name, os.fstat(file.fileno()).st_size), reader)
                    if reader.hash.hexdigest() != name:
                        raise ValueError("Invalid upstream blob " + digest)
        with temp.open("rb") as result:
            digest = hashlib.sha256()
            for chunk in iter(lambda: result.read(1024 * 1024), b""):
                digest.update(chunk)
        size = temp.stat().st_size
        os.replace(temp, output)
        print(json.dumps({"file": output.name, "bytes": size, "sha256": digest.hexdigest(),
                          "index": INDEX, "manifest": AMD64, "config": CONFIG}))
    finally:
        if temp.exists():
            temp.unlink()


def from_export(source, output):
    if source != "-" and Path(source).is_dir():
        directory = Path(source)
        nested = directory / "blobs" / "sha256"
        write_component(nested if nested.is_dir() else directory, output)
        return
    stream = contextlib.nullcontext(sys.stdin.buffer) if source == "-" else open(source, "rb")
    with stream as file, tempfile.TemporaryDirectory() as staging:
        directory = Path(staging)
        with tarfile.open(fileobj=file, mode="r|*") as export:
            for entry in export:
                if entry.isfile() and re.fullmatch(r"blobs/sha256/[a-f0-9]{64}", entry.name):
                    with (directory / entry.name.split("/")[-1]).open("xb") as dest:
                        shutil.copyfileobj(export.extractfile(entry), dest, length=1024 * 1024)
        write_component(directory, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", help="Docker image save OCI tar, '-' for stdin, or extracted OCI blobs")
    parser.add_argument("output", type=Path, help="Destination offline component tar")
    args = parser.parse_args()
    from_export(args.source, args.output)
