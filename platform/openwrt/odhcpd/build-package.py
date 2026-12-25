"""Produce a local APK with the official IPv6-only package's files and lifecycle scripts."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

UPSTREAM_APK = "a8a9b87839e67b64543ec102843d88956a841aa27f146d092feb2c615011b8ea"
VERSION = "2026.06.29~5d7be43f-r1227"
NAME = "odhcpd-ipv6only"


def run(apk, args, **kwargs):
    return subprocess.run([apk, *args], check=True, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sdk", type=Path)
    parser.add_argument("official_apk", type=Path)
    parser.add_argument("output_apk", type=Path)
    args = parser.parse_args()
    apk = args.sdk.resolve() / "staging_dir/host/bin/apk"
    official = args.official_apk.resolve()
    output = args.output_apk.resolve()
    if hashlib.sha256(official.read_bytes()).hexdigest() != UPSTREAM_APK:
        raise ValueError("Expected the r1226 OpenWrt 25.12.5 official odhcpd-ipv6only package")
    os.environ["SOURCE_DATE_EPOCH"] = "1782600361"
    with tempfile.TemporaryDirectory() as directory:
        scratch = Path(directory)
        root = scratch / "root"
        root.mkdir()
        run(apk, ["extract", "--allow-untrusted", "--destination", root, official])
        binary = root/"usr/sbin/odhcpd"
        subprocess.run(["sh", Path(__file__).with_name("build.sh"), args.sdk, binary], check=True)
        meta = run(apk, ["adbdump", official], capture_output=True, text=True).stdout
        prefix = meta.split("scripts:\n", 1)[1].split("\n# data block", 1)[0]
        scripts = {}
        for line in prefix.splitlines():
            if line.startswith("  ") and not line.startswith("    ") and line.endswith(": |"):
                name = line.strip()[:-3]
                scripts[name] = []
            elif line.startswith("    "):
                scripts[name].append(line[4:])
            else:
                raise ValueError("Unexpected lifecycle script format")
        if set(scripts) != {"pre-deinstall", "post-install", "post-upgrade"}:
            raise ValueError("Unexpected package lifecycle hooks")
        command = ["mkpkg", "--output", output, "--files", root]
        for key, value in {
            "name": NAME, "version": VERSION, "arch": "x86_64", "license": "GPL-2.0",
            "origin": "feeds/base/network/services/odhcpd", "maintainer": "Elysium OS",
            "description": "OpenWrt IPv6 RA/DHCPv6 service with scoped local DNS for Elysium OS",
            "depends": "libc libjson-c5 libnl-tiny1 libubox20260213 libubus20251202 libuci20250120",
            "provides": "odhcpd-ipv6only-any",
        }.items():
            command += ["--info", key + ":" + value]
        for kind, lines in scripts.items():
            script = scratch / kind
            script.write_text("\n".join(lines) + "\n")
            command += ["--script", f"{kind}:{script}"]
        for f in root.rglob("*"):
            os.utime(f, (1782600361, 1782600361), follow_symlinks=False)
        run(apk, command)
        print("APK", hashlib.sha256(output.read_bytes()).hexdigest(), output)


if __name__ == "__main__":
    main()
