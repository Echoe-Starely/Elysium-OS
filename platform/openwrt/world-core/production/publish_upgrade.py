"""Publish a signed single-system upgrade after the installed Chat and rollback checks."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import tempfile


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def check_acceptance(proof, vm, readback):
    release = proof["manifest"]["releaseCounter"]
    assert release >= 1235 and proof["verified"] is True
    assert vm["status"] == "PASS" and vm["usesPhysicalDevices"] is False
    assert vm["candidate"] == proof["bundle"]["sha256"] and vm["parent"] == proof["parentBundleSha256"]
    active = vm[f"r{release}"]
    assert (active["phase"], int(active["counter"]), active["bundleSha256"], active["manifestSha256"]) == (
        "confirmed", release, vm["candidate"], proof["manifestSha256"])
    assert active["guestImageAndKernelVerified"] is True
    assert vm["upgradedChat"] == vm["coldChat"] == 200
    assert vm["oldChat"] == vm["rollbackChat"] == (503 if release == 1235 else 200)
    assert len(bytes.fromhex(vm["checkpointSha256"])) == 32
    assert readback["release"] == release and readback["bundleSha256"] == vm["candidate"]
    assert readback["rootfsSha256"] == proof["manifest"]["rootfs"]["sha256"]
    files = {"/"+n:sha for n,sha in proof["packagedChat"]["components"].items()}
    assert files and vm["installedComponentCount"] == 1 + len(files)
    assert {n:data["sha256"] for n,data in readback["files"].items()} == files
    assert all(data["owner"] == "0:0" and data["mode"] in ("0644", "0755") for data in readback["files"].values())


def publish_copy(source, target):
    # The destination appears only after a complete, hash-verified copy.
    expected = digest(source)
    if not target.exists():
        with tempfile.TemporaryDirectory(dir=target.parent) as scratch:
            pending = Path(scratch)/"verified"
            with source.open("rb") as src, pending.open("xb") as dest:
                shutil.copyfileobj(src,dest,1024*1024)
                dest.flush()
                os.fsync(dest.fileno())
            assert digest(pending) == expected
            try:
                os.link(pending,target)
            except FileExistsError:
                pass
    assert target.is_file() and not target.is_symlink() and digest(target) == expected, target


def verify_parent(releases, explicit, release, expected_digest):
    name = f"Elysium-OS-x86-64-r{release - 1}-Single-Update.elyupd"
    parent = explicit if explicit is not None else releases / name
    if parent.name != name or not parent.is_file() or digest(parent) != expected_digest:
        raise ValueError(f"Parent bundle does not match the verified r{release - 1} input: {parent}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("candidate", "upgrade-receipt", "component-readback", "public-key", "releases", "evidence"):
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--parent-bundle", type=Path,
                        help="Location of the signed parent when retained outside the release directory")
    args = parser.parse_args()
    assert __debug__
    proof_file = args.candidate/"verified.json"
    proof = json.loads(proof_file.read_bytes())
    vm = json.loads(args.upgrade_receipt.read_text(encoding="utf-8-sig"))
    readback = json.loads(args.component_readback.read_bytes())
    check_acceptance(proof, vm, readback)
    assert readback["externallyVerifiedReceiptSha256"] == digest(proof_file)
    release = proof["manifest"]["releaseCounter"]
    filename = f"Elysium-OS-x86-64-r{release}-Single-Update.elyupd"
    assert proof["bundle"]["filename"] == filename and args.releases.is_dir()
    verify_parent(args.releases, args.parent_bundle, release, proof["parentBundleSha256"])
    archive, checksum = args.candidate/filename, args.candidate/(filename+".sha256")
    assert checksum.read_bytes() == f'{proof["bundle"]["sha256"]}  {filename}\n'.encode()
    spec = importlib.util.spec_from_file_location("archive", Path(__file__).with_name("legacy-image-helpers.py"))
    tools = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tools)
    with tempfile.TemporaryDirectory() as tmp:
        tools.verified_bundle(archive, proof, args.public_key.read_bytes(), Path(tmp))
    args.evidence.mkdir(parents=True, exist_ok=True)
    for source, name in ((proof_file,"firmware-readback.json"),(args.upgrade_receipt,"upgrade-and-rollback.json"),
                         (args.component_readback,"chat-readback.json")):
        publish_copy(source,args.evidence/name)
    publish_copy(checksum,args.releases/checksum.name)
    publish_copy(archive,args.releases/filename)
    print(filename, proof["bundle"]["sha256"])


if __name__ == "__main__":
    main()
