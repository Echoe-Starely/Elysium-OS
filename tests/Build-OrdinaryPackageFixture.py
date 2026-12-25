"""Build the signed old version for the disposable OpenWrt file-publication test."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile


NAME = "libnl-tiny1"
OLD = "2025.12.02~40493a65-r0"
NEW = "2025.12.02~40493a65-r1"
LIBRARY = "usr/lib/libnl-tiny.so.1"
MARKER = b"\nElysium disposable old package fixture\n"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(command, **kwargs):
    return subprocess.run(command, stdin=subprocess.DEVNULL, timeout=20, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--tools", type=Path, required=True)
    parser.add_argument("--builder", type=Path, required=True,
                        help="host APK build with mkpkg and mkndx enabled")
    parser.add_argument("--rpcd-module", action="store_true",
                        help="build the old module for the native managed-rpcd boot test")
    args = parser.parse_args()
    if args.rpcd_module:
        name, old_version, new_version = "rpcd-mod-ucode", "2026.07.19~e37ed9d8-r0", "2026.07.19~e37ed9d8-r1"
        payload = "usr/lib/rpcd/ucode.so"
    else:
        name, old_version, new_version = NAME, OLD, NEW
        payload = LIBRARY
    package_list = f"lib/apk/packages/{name}.list"
    project = Path(__file__).resolve().parents[1]
    profiles = project / "platform/openwrt/profiles"
    tools = args.tools.resolve(strict=True)
    builder = args.builder.resolve(strict=True)
    output = args.output.resolve()
    if not output.is_relative_to(project / ".tmp") or output.exists():
        raise ValueError("output must be a new directory under project .tmp")
    frozen = json.loads((profiles / "multi-uplink-artifacts.json").read_bytes())
    artifact, = [p for p in frozen["artifacts"] if (p["name"], p["version"]) == (name, new_version)]
    script_catalog = json.loads((profiles / "multi-uplink-script-catalog.json").read_bytes())
    for filename, expected in script_catalog["tools"].items():
        if sha((tools / filename).read_bytes()) != expected:
            raise ValueError(f"frozen APK tool differs: {filename}")
    source = (args.artifacts / artifact["filename"]).read_bytes()
    if len(source) != artifact["bytes"] or sha(source) != artifact["sha256"]:
        raise ValueError("official source artifact differs")
    reader_path = project / "platform/openwrt/tools/Freeze-PackageInitCatalog.py"
    spec = importlib.util.spec_from_file_location("fixture_apk_reader", reader_path)
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    metadata = reader.metadata_from_snapshot(source, tools)
    bodies = reader.data_blocks(source)
    files = {}
    for i, directory in enumerate(metadata["paths"], 1):
        for j, entry in enumerate(directory.get("files", []), 1):
            path = directory["name"] + "/" + entry["name"]
            if path not in (payload, package_list) or "target" in entry or path in files:
                raise ValueError(f"unexpected source entry: {path}")
            data = bodies[(i, j)]
            if sha(data) != entry["hash"] or len(data) != entry["size"]:
                raise ValueError(f"source bytes differ: {path}")
            files[path] = (entry, data)
    if set(files) != {payload, package_list}:
        raise ValueError("incomplete source payload")
    entry, official = files[payload]
    old = official + MARKER
    if len(old) > 64 * 1024:
        raise ValueError("fixture exceeds file publication limit")
    output.mkdir(mode=0o700)
    apk = [str(tools / "libc.so"), "--library-path", str(tools), str(tools / "apk"),
           "--no-network", "--no-cache", "--repositories-file", "/dev/null"]
    build_apk = [str(builder), "--no-network", "--no-cache", "--repositories-file", "/dev/null"]
    build_env = {"LC_ALL": "C", "LD_LIBRARY_PATH": str(builder.parent)}
    with tempfile.TemporaryDirectory(prefix="elysium-ordinary-fixture-") as tmp:
        temp = Path(tmp)
        root = temp / "payload"
        key = temp / "fixture.rsa"
        keys = temp / "keys"
        keys.mkdir(mode=0o700)
        public = keys / "elysium-ordinary-fixture.rsa.pub"
        run(["openssl", "genrsa", "-traditional", "-out", str(key), "2048"], check=True)
        run(["openssl", "rsa", "-in", str(key), "-pubout", "-out", str(public)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for path, (meta, body) in files.items():
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            target.write_bytes(old if path == payload else body)
            target.chmod(meta["acl"]["mode"])
            timestamp = meta["mtime"] - int(path == payload)
            os.utime(target, (timestamp, timestamp))
        package = output / f"{name}-{old_version}.apk"
        index = output / "packages.adb"
        build = [*build_apk, "mkpkg", "--sign-key", str(key),
                 "-F", str(root), "-o", str(package)]
        fields = [f"name:{name}", f"version:{old_version}", "arch:x86_64",
                  "description:Disposable Elysium OS file-publication test fixture"]
        if args.rpcd_module:
            fields.append("depends:" + " ".join(metadata["info"]["depends"]))
        else:
            fields.extend(("depends:libc", "provides:libnl-tiny libnl-tiny-any", "provider-priority:10"))
        for field in fields:
            build.extend(("-I", field))
        run(build, env=build_env, check=True)
        run([*build_apk, "--keys-dir", str(keys), "mkndx", "--sign-key", str(key),
             "-o", str(index), str(package)], env=build_env, check=True)
        run([*apk, "--keys-dir", str(keys), "verify", str(package), str(index)], check=True)
        empty_keys = temp / "empty"
        empty_keys.mkdir()
        for artifact_path in (package, index):
            result = run([*apk, "--keys-dir", str(empty_keys), "verify", str(artifact_path)],
                         capture_output=True, text=True)
            if result.returncode == 0 or "UNTRUSTED signature" not in result.stdout + result.stderr:
                raise ValueError(f"fixture signature must require its dedicated public key: {result}")
        (output / public.name).write_bytes(public.read_bytes())
    manifest = {
        "schemaVersion": 1, "package": name, "oldVersion": old_version, "newVersion": new_version,
        "oldPackage": package.name, "publicKey": public.name, "index": index.name,
        "files": {p.name: sha(p.read_bytes()) for p in (package, index, output / public.name)},
        "oldLibrarySha256": sha(old), "newLibrarySha256": sha(official),
        "officialArtifactSha256": artifact["sha256"],
        "fixtureBuilderSha256": sha(builder.read_bytes()),
        "oldMtime": entry["mtime"] - 1, "newMtime": entry["mtime"],
        "privateSigningKeyRetained": False,
    }
    (output / "fixture.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest))


if __name__ == "__main__":
    main()
