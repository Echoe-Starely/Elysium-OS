"""Build an x86 UEFI development image with the verified native package and console."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import struct


WORLD_DIR = Path(__file__).resolve().parents[1]
WORLD_BINARIES = {
    "world-core": "usr/lib/elysium/world/world-core",
    "elysium-world-native": "usr/sbin/elysium-world-native",
    "elysium-world": "usr/sbin/elysium-world",
}
WORLD_SCRIPTS = {
    "package/elysiumd/files/elysium-world.init": "etc/init.d/elysium-world",
    "package/elysiumd/files/elysium-world-guard.init": "etc/init.d/elysium-world-guard",
    "package/elysiumd/files/elysium-world-runner": "usr/sbin/elysium-world-runner",
    "package/elysiumd/files/elysium-world-network.sh": "usr/share/elysium/world/network.sh",
    "package/elysiumd/files/world-network-settings.uc": "usr/share/elysium/world/network-settings.uc",
    "world-core/transparent.sh": "usr/share/elysium/world/transparent.sh",
}
GEO_DATA = {
    "GeoIP.dat": "304ac8a1cbcc8166e4f5a4f32955e4d0fb77a1bd713583e371b30ee27f3659d8",
    "GeoSite.dat": "db0c704c3d2d4705729d49d09ec7347c0ec6304c45c856d5456063d4ac5ef1d7",
}


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def stage_world(artifacts, overlay):
    """Stage the same native payload for a new image and an upgrade."""
    hashes = {}
    for name, location in WORLD_BINARIES.items():
        source = artifacts / name
        with source.open("rb") as stream:
            header = stream.read(64)
            if len(header) != 64 or header[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", header, 18)[0] != 62:
                raise ValueError(f"{name} must be a Linux x86-64 executable")
            offset = struct.unpack_from("<Q", header, 32)[0]
            size, count = struct.unpack_from("<HH", header, 54)
            if size != 56 or not 0 < count <= 128:
                raise ValueError(f"invalid ELF program headers in {name}")
            stream.seek(offset)
            for _ in range(count):
                entry = stream.read(size)
                if len(entry) != size or struct.unpack_from("<I", entry)[0] == 3:
                    raise ValueError(f"{name} requires a static Linux build")
        destination = overlay / location
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
        destination.chmod(0o755)
        hashes[name] = digest(destination)
    for name, location in WORLD_SCRIPTS.items():
        destination = overlay / location
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes((WORLD_DIR / name).read_bytes().replace(b"\r\n", b"\n"))
        destination.chmod(0o644 if name.endswith(".uc") else 0o755)
    for name, expected in GEO_DATA.items():
        source = artifacts / name
        if digest(source) != expected:
            raise ValueError(f"World geodata differs from the pinned version: {name}")
        destination = overlay / "usr/lib/elysium/world" / name
        shutil.copyfile(source, destination)
        destination.chmod(0o644)
    notices = overlay / "usr/share/elysium/world/world-protocols-LICENSE.txt"
    shutil.copyfile(WORLD_DIR / "world-core/production/licenses/world-protocols.txt", notices)
    notices.chmod(0o644)
    return {
        "core": "world-core", "implementation": "rust", "coreVersion": "0.1.0",
        "coreSha256": hashes["world-core"], "supervisorSha256": hashes["elysium-world"],
        "nativeProfileHelperSha256": hashes["elysium-world-native"], "geodata": GEO_DATA,
    }


def main():
    from elysium_console_assets import install_console

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--builder", required=True, type=Path)
    parser.add_argument("--product-manifest", required=True, type=Path)
    parser.add_argument("--console", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--container-engine", action="store_true")
    parser.add_argument("--world-artifacts", type=Path)
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[3]
    profile = json.loads((project / "platform/openwrt/profiles/n5105/profile.json").read_bytes())
    archive = profile["buildBaseline"]["artifacts"]["imageBuilder"]
    if args.archive.name != archive["filename"] or digest(args.archive) != archive["sha256"]:
        raise ValueError("ImageBuilder archive differs from the frozen profile")
    builder = args.builder.resolve()
    output = args.output.resolve()
    builder_cache = Path.home() / ".cache/elysium-imagebuilders"
    if (not builder.is_relative_to(project / ".tmp") and not builder.is_relative_to(builder_cache)) or not output.is_relative_to(project / ".tmp") or output.exists():
        raise ValueError("builder must use the workspace or private Linux cache; new output must use workspace .tmp")
    expected_builder = archive["filename"].removesuffix(".tar.zst")
    if builder.name != expected_builder:
        raise ValueError("builder directory must match the verified archive")
    if not builder.exists():
        builder.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["tar", "--zstd", "-xf", str(args.archive), "-C", str(builder.parent)], check=True)
    product = json.loads(args.product_manifest.read_bytes())
    if product.get("worldIncluded", False) is not bool(args.world_artifacts):
        raise ValueError("World application package and runtime artifacts must be included together")
    apk = args.product_manifest.parent / product["package"]["filename"]
    package_version = product["package"].get("version", "")
    if (not package_version or not apk.name.startswith("elysiumd-")
            or not apk.name.endswith(".apk")
            or apk.name.removeprefix("elysiumd-").removesuffix(".apk") != package_version):
        raise ValueError("native package filename and manifest version do not match")
    if product["package"]["name"] != "elysiumd" or digest(apk) != product["package"]["sha256"]:
        raise ValueError("native package differs from its verification manifest")
    console = args.console.resolve(strict=True)
    if not console.is_relative_to(project / ".tmp") or not (console / "index.html").is_file():
        raise ValueError("a built console under workspace .tmp is required")
    output.mkdir()
    # DrvFS may ignore chmod; stage on the case-sensitive Linux filesystem too.
    overlay = builder / "elysium-overlays" / output.name
    overlay.parent.mkdir(exist_ok=True)
    shutil.copytree(project / "platform/openwrt/image/files", overlay)
    web = overlay / "usr/share/elysium/console"
    install_console(console, web)
    if web.stat().st_uid != os.getuid() or web.stat().st_mode & 0o022:
        raise ValueError("console directory must be root-owned and not group/other writable")
    for path in web.rglob("*"):
        if path.is_symlink() or (path.is_file() and path.stat().st_size > 4 * 1024 * 1024):
            raise ValueError(f"unsupported console asset: {path.relative_to(web)}")
    for path in overlay.rglob("*"):
        if path.is_dir(): path.chmod(0o755)
        elif path.is_file(): path.chmod(0o644)
    defaults = overlay / "etc/uci-defaults/90-elysium-first-boot"
    defaults.chmod(0o755)
    world = stage_world(args.world_artifacts, overlay) if args.world_artifacts else None
    image_info = {"schemaVersion": 1, "product": "Elysium OS", "development": True,
                  "configurationSchema": 2,
                  "baseRelease": profile["buildBaseline"]["release"], "package": product["package"],
                  "managementAddress": "10.0.11.11", "defaultUsername": "Elysium",
                  "containerEngineIncluded": args.container_engine}
    if world:
        image_info["world"] = world
    image_info_path = overlay / "etc/elysium/image.json"
    image_info_path.parent.mkdir(parents=True, exist_ok=True)
    image_info_path.write_text(json.dumps(image_info, indent=2) + "\n")
    key = builder / "keys/local-private-key.pem"
    public = builder / "keys/local-public-key.pem"
    if not key.exists():
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)], check=True)
        key.chmod(0o600)
        subprocess.run(["openssl", "ec", "-in", str(key), "-pubout", "-out", str(public)], check=True)
        for path in (key, public):
            path.write_bytes(b"untrusted comment: Local build key\n" + path.read_bytes())
    local_apk = builder / "packages" / apk.name
    retired = builder / "elysium-package-cache" / output.name
    for previous in (builder / "packages").glob("elysiumd-*.apk"):
        if previous.name != apk.name:
            if previous.is_symlink() or not previous.is_file():
                raise ValueError("unsupported local package cache entry")
            retired.mkdir(parents=True, exist_ok=True)
            previous.rename(retired / previous.name)
    shutil.copyfile(apk, local_apk)
    host_apk = builder / "staging_dir/host/bin/apk"
    subprocess.run([str(host_apk), "adbsign", "--allow-untrusted", "--reset-signatures", "--sign-key", str(key), str(local_apk)], check=True)
    subprocess.run([str(host_apk), "--keys-dir", str(public.parent), "verify", str(local_apk)], check=True)
    # Keep the root filesystem variant and UEFI layout fixed for the first image.
    config = builder / ".config"
    text = config.read_text()
    text = text.replace("CONFIG_TARGET_ROOTFS_PARTSIZE=104", "CONFIG_TARGET_ROOTFS_PARTSIZE=512")
    text = text.replace("CONFIG_TARGET_ROOTFS_SQUASHFS=y", "# CONFIG_TARGET_ROOTFS_SQUASHFS is not set")
    config.write_text(text)
    # The pinned ImageBuilder otherwise carries one package's explicit version
    # into later unversioned packages. Reset it for each entry in the private
    # build cache, and record the actual Makefile used for reproducibility.
    builder_makefile = builder / "Makefile"
    make_text = builder_makefile.read_text()
    package_name = '  $(eval pkg_name:=$(firstword $(subst =, ,$(pkg))))\n'
    reset_version = '  $(eval pkg_ver:=)\n' + package_name
    if reset_version not in make_text:
        if make_text.count(package_name) != 1:
            raise ValueError("unexpected ImageBuilder package formatter")
        builder_makefile.write_text(make_text.replace(package_name, reset_version, 1))
    packages = " ".join(["elysiumd", "rpcd-mod-ucode", "kmod-igc", "kmod-e1000e", "kmod-r8169", "-uhttpd", "-luci"])
    if args.container_engine:
        packages += " docker=29.6.1-r1 dockerd=29.6.1-r1 firewall4 -firewall"
    log_path = output / "build.log"
    with log_path.open("wb") as log:
        result = subprocess.run(["make", "image", "PROFILE=generic", f"PACKAGES={packages}",
                                 f"FILES={overlay}", "DISABLED_SERVICES=rpcd uhttpd mwan3 ddns dockerd containerd"],
                                cwd=builder, stdout=log, stderr=subprocess.STDOUT,
                                env={**os.environ, "FORCE_UNSAFE_CONFIGURE": "1",
                                     "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"})
    if result.returncode:
        raise RuntimeError(f"ImageBuilder failed, see {log_path}")
    shutil.copytree(overlay, output / "files")
    source = builder / "bin/targets/x86/64/openwrt-25.12.5-x86-64-generic-ext4-combined-efi.img.gz"
    compressed = output / "elysium-os-x86-64-uefi-development.img.gz"
    shutil.copyfile(source, compressed)
    package_manifest = source.with_name(source.name.replace("-ext4-combined-efi.img.gz", ".manifest"))
    expected = f"elysiumd - {product['package']['version']}"
    installed = [line for line in package_manifest.read_text().splitlines() if line.startswith("elysiumd - ")]
    if installed != [expected]:
        raise ValueError("built image selected a different native product version")
    lines=package_manifest.read_text().splitlines()
    if args.container_engine and (
        "docker - 29.6.1-r1" not in lines or "dockerd - 29.6.1-r1" not in lines
        or not any(line.startswith("firewall4 - ") for line in lines)
        or any(line.startswith("firewall - ") for line in lines)
    ):
        raise ValueError("container image changed its engine version or firewall provider")
    if world and not all(any(line.startswith(package + " - ") for line in lines)
                         for package in ("ip-full", "kmod-nft-tproxy", "kmod-nft-socket")):
        raise ValueError("World image is missing its kernel or policy routing dependency")
    shutil.copyfile(package_manifest, output / "packages.manifest")
    image = output / "elysium-os-x86-64-uefi-development.img"
    with gzip.open(compressed, "rb") as source_stream, image.open("xb") as dest:
        shutil.copyfileobj(source_stream, dest, length=1024 * 1024)
    receipt = {"schemaVersion": 1, "status": "BUILT", "development": True,
               "configurationSchema": 2, "sshDefault": "disabled",
               "containerEngineIncluded": args.container_engine,
               "package": product["package"],
               "image": {"filename": image.name, "bytes": image.stat().st_size, "sha256": digest(image)},
               "compressed": {"filename": compressed.name, "sha256": digest(compressed)},
               "imageBuilderSha256": archive["sha256"], "sourcePackageSha256": digest(apk),
               "imageBuilderMakefileSha256": digest(builder_makefile), "packageVersionReset": True,
               "imagePackageSha256": digest(local_apk), "localPublicKeySha256": digest(public),
               "packageManifestSha256": digest(output / "packages.manifest"),
               "consoleFormat": "vite-split-v1",
               "consoleAssets": {str(p.relative_to(web)): digest(p) for p in web.rglob("*") if p.is_file()},
               "overlaySha256": {str(p.relative_to(overlay)): digest(p) for p in overlay.rglob("*") if p.is_file()}}
    if world:
        receipt["world"] = world
    (output / "image.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt["image"]))


if __name__ == "__main__":
    main()
