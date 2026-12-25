"""Frozen filesystem and ELYUPD1 verification routines used by the r1225 builder.

Stage this module as .tmp/qq-native-r1207/build.py in a fresh release-input
tree. Functions retain their production bodies; their historical standalone
release commands and unrelated previous-candidate work paths are excluded.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import PurePosixPath
import shutil
import stat
import struct
import subprocess
from types import SimpleNamespace

TRUST_ID = "618821099f931959363b5eb3f33602671e442d9f9e5dfc7d4879165b09b68066"
DOMAIN = b"Elysium OS system update v1\0"
MAGIC = b"ELYUPD1\0"
trust_id = TRUST_ID


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def sha_bytes(value):
    return hashlib.sha256(value).hexdigest()


def run(*args):
    return subprocess.check_output(args, stderr=subprocess.STDOUT)


@contextmanager
def mounted(image, location, *, read_only):
    options = "loop,nosuid,nodev,noexec," + ("ro,noload" if read_only else "rw")
    run("mount", "-t", "ext4", "-o", options, image, location)
    try:
        yield location
    finally:
        run("umount", location)


def tree(root):
    result = {}
    for path in root.rglob("*"):
        attributes = path.lstat()
        special = attributes.st_rdev
        attrs = sorted((key, os.getxattr(path, key, follow_symlinks=False))
                       for key in os.listxattr(path, follow_symlinks=False))
        metadata = (attributes.st_mode, attributes.st_uid, attributes.st_gid, attributes.st_ino,
                    attributes.st_nlink, attributes.st_mtime_ns, special, attrs)
        content = os.readlink(path) if path.is_symlink() else sha(path) if stat.S_ISREG(attributes.st_mode) else None
        result[path.relative_to(root).as_posix()] = (metadata, content)
    return result


def save(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")


def filesystem_geometry(image):
    lines = run("dumpe2fs", "-h", image).decode().splitlines()
    fields = {"Filesystem UUID", "Filesystem features", "Block count", "Block size", "Inode count",
              "Inode size", "Reserved block count", "Reserved GDT blocks"}
    return dict((key, value.strip()) for key, separator, value in (line.partition(":") for line in lines)
                if separator and key in fields)


def hashed(data):
    return hashlib.sha256(data).hexdigest()


def verified_bundle(path, receipt, key, output):
    info = receipt['manifest']
    assert sha(path) == receipt['bundle']['sha256'] and info['keyId'] == hashed(key) == trust_id
    with path.open('rb') as stream:
        assert stream.read(8) == b'ELYUPD1\0'
        size, = struct.unpack('<I',stream.read(4))
        signature, raw = stream.read(64), stream.read(size)
        assert len(signature)==64 and json.loads(raw)==info and hashed(raw)==receipt['manifestSha256']
        (output/'key.der').write_bytes(bytes.fromhex('302a300506032b6570032100')+key)
        (output/'sig').write_bytes(signature)
        (output/'message').write_bytes(b'Elysium OS system update v1\0'+raw)
        subprocess.run(['openssl','pkeyutl','-verify','-pubin','-keyform','DER','-inkey',output/'key.der',
                        '-rawin','-in',output/'message','-sigfile',output/'sig'],check=True)
        assert hashed(stream.read(info['kernel']['bytes']))==info['kernel']['sha256']
        root = output/'root.ext4'
        with root.open('xb') as target:
            shutil.copyfileobj(stream,target,1024*1024)
        assert root.stat().st_size==info['rootfs']['bytes'] and sha(root)==info['rootfs']['sha256']
    return root


def destination(root, name):
    rel = PurePosixPath(name)
    assert not rel.is_absolute() and rel.as_posix() == name and ".." not in rel.parts
    candidate = root / name
    assert candidate.parent.resolve().is_relative_to(root) and not candidate.is_symlink()
    return candidate


old = SimpleNamespace(
    TRUST_ID=TRUST_ID,
    DOMAIN=DOMAIN,
    MAGIC=MAGIC,
    sha=sha,
    sha_bytes=sha_bytes,
    run=run,
    mounted=mounted,
    tree=tree,
    save=save,
    filesystem_geometry=filesystem_geometry,
)
bundle = SimpleNamespace(verified_bundle=verified_bundle)
