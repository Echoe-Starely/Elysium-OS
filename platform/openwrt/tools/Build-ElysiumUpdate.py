"""Build a signed development U3 bundle from a verified ordinary image (files only)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tempfile
from elysium_root_growth import prepare_root_for_online_growth
from elysium_console_assets import verify_image_console

DOMAIN = b"Elysium OS system update v1\0"
MAGIC = b"ELYUPD1\0"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(*args):
    return subprocess.check_output([str(value) for value in args], stderr=subprocess.STDOUT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--signing-key", required=True, type=Path)
    parser.add_argument("--release-counter", required=True, type=int)
    parser.add_argument("--single-root", action="store_true", help="Target an installed single-root system")
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[3]
    source_manifest = args.manifest.resolve(strict=True)
    info = json.loads(source_manifest.read_bytes())
    filename = info["image"]["filename"]
    if Path(filename).name != filename:
        raise ValueError("source image must use a plain filename")
    source = source_manifest.parent / filename
    output = args.output.resolve()
    if (info["status"] != "BUILT" or info["development"] is not True
            or not source.resolve().is_relative_to(project / ".tmp")
            or source.is_symlink() or not source.is_file()
            or sha(source) != info["image"]["sha256"]):
        raise ValueError("verified development image under workspace .tmp required")
    if (not output.is_relative_to(project / ".tmp") or output.exists()
            or not 0 < args.release_counter <= 2**64 - 1):
        raise ValueError("new workspace .tmp output and positive u64 counter required")
    key = args.signing_key
    attrs = key.lstat()
    if (not stat.S_ISREG(attrs.st_mode) or attrs.st_nlink != 1
            or attrs.st_uid != os.geteuid() or attrs.st_mode & 0o077
            or not 0 < attrs.st_size <= 4096):
        raise ValueError("signing key must be an owner-private regular file")
    public_der = run("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER")
    if len(public_der) != 44 or public_der[:12] != bytes.fromhex("302a300506032b6570032100"):
        raise ValueError("an Ed25519 signing key is required")
    public = public_der[12:]
    with source.open("rb") as stream:
        stream.seek(512)
        header = stream.read(512)
        if header[:8] != b"EFI PART":
            raise ValueError("ordinary GPT input required")
        offset = struct.unpack_from("<Q", header, 72)[0]
        count, entry_size = struct.unpack_from("<II", header, 80)
        if count > 128 or count < 2 or entry_size != 128:
            raise ValueError("unsupported GPT table")
        stream.seek(offset * 512)
        entries = stream.read(count * entry_size)
        esp_start, esp_end = struct.unpack_from("<QQ", entries, 32)
        root_start, root_end = struct.unpack_from("<QQ", entries, entry_size + 32)
        root_bytes = (root_end - root_start + 1) * 512
        limit = (32 << 30) if args.single_root and args.release_counter >= 1282 else (512 << 20)
        if (not (512 << 20) <= root_bytes <= limit or root_bytes % (1 << 20) or root_start <= esp_end
                or root_end * 512 + 512 > source.stat().st_size or esp_start < 34):
            raise ValueError("expected nonoverlapping EFI and a supported aligned root")
    version = info["package"]["version"]
    if (not 0 < len(version) <= 64
            or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_+" for c in version)):
        raise ValueError("invalid package version")
    tools = Path("/root/.cache/elysium-imagebuilders/openwrt-imagebuilder-25.12.5-x86-64.Linux-x86_64/staging_dir/host/bin")
    with tempfile.TemporaryDirectory(prefix="elysium-update-") as temporary:
        work = Path(temporary)
        run(tools / "mcopy", "-i", f"{source}@@{esp_start * 512}", "::/boot/vmlinuz", work / "kernel")
        rootfs = work / "rootfs"
        with source.open("rb") as stream, rootfs.open("xb") as target:
            stream.seek(root_start * 512)
            left = root_bytes
            while left:
                block = stream.read(min(left, 1024 * 1024))
                if not block:
                    raise ValueError("truncated root partition")
                if block.strip(b"\0"):
                    target.write(block)
                else:
                    target.seek(len(block), 1)
                left -= len(block)
            target.truncate()
        root_growth = prepare_root_for_online_growth(rootfs, root_bytes)
        if not run("debugfs", "-R", "cat /usr/share/elysium/access-policy-v1", rootfs).endswith(b"elysium-access-policy-v1\n"):
            raise ValueError("configuration schema 2 requires the secure access policy capability")
        console_stat = run("debugfs", "-R", "stat /usr/share/elysium/console", rootfs).decode(errors="replace")
        index_stat = run("debugfs", "-R", "stat /usr/share/elysium/console/index.html", rootfs).decode(errors="replace")
        if not re.search(r"Inode: .*Type: directory", console_stat) or not re.search(r"User: *0 *Group: *0", console_stat):
            raise ValueError("console directory must be root-owned")
        if not re.search(r"Mode: *0?755", console_stat) or re.search(r"Mode: *0?7[2367]", console_stat):
            raise ValueError("console directory mode is unsafe")
        if not re.search(r"Inode: .*Type: regular", index_stat) or not re.search(r"User: *0 *Group: *0", index_stat):
            raise ValueError("console index must be root-owned")
        if not re.search(r"Mode: *0?644", index_stat):
            raise ValueError("console index mode is unsafe")

        def read_asset(name):
            # Keep debugfs diagnostics out of the bytes used to check the digest.
            return subprocess.check_output(
                ["debugfs", "-R", f"cat /usr/share/elysium/console/{name}", rootfs],
                stderr=subprocess.PIPE,
            )

        # Legacy images predate split resources and have no consoleFormat.
        if "consoleFormat" in info:
            if info["consoleFormat"] != "vite-split-v1":
                raise ValueError("unsupported console format")
            verify_image_console(info["consoleAssets"], read_asset)
        manifest = {
            "schemaVersion": 1, "product": "Elysium OS", "architecture": "x86_64",
            "layout": "elysium-single-v1-development" if args.single_root else "elysium-ab-v1-development",
            "version": version,
            "releaseCounter": args.release_counter, "configurationSchema": 2,
            "development": True, "keyId": hashlib.sha256(public).hexdigest(),
            "kernel": {"bytes": (work / "kernel").stat().st_size, "sha256": sha(work / "kernel")},
            "rootfs": {"bytes": root_bytes, "sha256": sha(rootfs)},
        }
        if args.single_root and args.release_counter >= 1282:
            native = json.loads(subprocess.check_output(
                ["debugfs", "-R", "cat /etc/elysium/image.json", rootfs], stderr=subprocess.PIPE))
            if not {"chat", "world"} <= native.get("bundledApps", {}).keys():
                raise ValueError("single-root update requires native application metadata")
            manifest["applicationApi"] = 1
        if not 0 < manifest["kernel"]["bytes"] <= 20 * 1024**2:
            raise ValueError("kernel exceeds development EFI slot bound")
        encoded = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode()
        (work / "message").write_bytes(DOMAIN + encoded)
        signature = run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", work / "message")
        if len(signature) != 64:
            raise ValueError("unexpected signature length")
        # All target paths are file outputs. Private signing material stays outside the bundle.
        output.mkdir()
        target = output / "elysium-os-x86-64-development.elyupd"
        header = MAGIC + struct.pack("<I", len(encoded)) + signature + encoded
        with target.open("xb") as stream:
            stream.write(header)
            for payload in [work / "kernel", rootfs]:
                with payload.open("rb") as content:
                    shutil.copyfileobj(content, stream, 1024 * 1024)
            stream.flush()
            os.fsync(stream.fileno())
        if sha(source) != info["image"]["sha256"]:
            raise ValueError("source image changed during signing")
        (output / "public-key.bin").write_bytes(public)
        (output / "manifest.json").write_bytes(encoded + b"\n")
        discovery = output / "current.elyrel"
        discovery.write_bytes(header)
        receipt = {"schemaVersion": 1, "status": "BUILT", "development": True,
                   "bundle": {"filename": target.name, "bytes": target.stat().st_size, "sha256": sha(target)},
                   "manifestSha256": hashlib.sha256(encoded).hexdigest(), "manifest": manifest,
                   "discovery": {"filename": discovery.name, "bytes": len(header), "sha256": sha(discovery)},
                   "publishedBundleFilename": hashlib.sha256(encoded).hexdigest() + ".elyupd",
                   "sourceImageSha256": info["image"]["sha256"], "sourceManifestSha256": sha(source_manifest),
                   "signingPrivateKeyIncluded": False}
        receipt['rootGrowthNormalization'] = root_growth
        (output / "bundle.json").write_bytes((json.dumps(receipt, indent=2) + "\n").encode())
        print(json.dumps(receipt))


if __name__ == "__main__":
    main()
