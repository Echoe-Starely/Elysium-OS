"""Run transparent routing regression tests inside an x86 Linux VM with no network adapters.

All inputs are local, read-only files. The two emulated Ethernet links exist only
inside the guest. --cache may name a disposable directory to reuse the base initrd.
"""
import argparse
import gzip
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile

sys.dont_write_bytecode = True
from world_core_hy2_smoke import certificates


ROOT = Path(__file__).resolve().parents[1]


def client_initial(openssl):
    """Capture one actual 1200-byte QUIC v1 Client Initial on host loopback."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as capture:
        capture.bind(("127.0.0.1", 0))
        capture.settimeout(3)
        target = f"127.0.0.1:{capture.getsockname()[1]}"
        child = subprocess.Popen([openssl, "s_client", "-quic", "-alpn", "h3",
                                  "-groups", "P-256", "-servername", "world.test", "-connect", target],
                                 stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            packet = capture.recv(65535)
        finally:
            child.kill()
            _, error = child.communicate()
        if len(packet) != 1200 or packet[0] & 0xf0 != 0xc0 or packet[1:5] != b"\x00\x00\x00\x01":
            raise RuntimeError(f"expected one 1200-byte QUIC v1 Initial: {len(packet)}, {error!r}")
        return packet


class Initrd:
    def __init__(self, path):
        self.out = gzip.GzipFile(str(path), "wb", compresslevel=1)
        self.seen = set()
        self.inode = 0

    def add(self, name, data=b"", kind=stat.S_IFREG, mode=0o755, dev=(0, 0)):
        if name in self.seen:
            return
        if "/" in name:
            self.add(name.rpartition("/")[0], kind=stat.S_IFDIR)
        self.seen.add(name)
        self.inode += 1
        name = name.encode() + b"\0"
        fields = (self.inode, kind | mode, 0, 0, 1, 0, len(data), 0, 0, *dev, len(name), 0)
        header = b"070701" + b"".join(f"{v:08x}".encode() for v in fields) + name
        self.out.write(header + b"\0" * (-len(header) % 4))
        self.out.write(data)
        self.out.write(b"\0" * (-len(data) % 4))

    def finish(self):
        self.add("TRAILER!!!", kind=0, mode=0)
        self.out.close()


def openwrt_partition(path):
    with path.open("rb") as src:
        src.seek(512)
        header = src.read(512)
        if not header.startswith(b"EFI PART"):
            raise ValueError("expected a pristine GPT ext4-combined-efi image")
        start, count, size = struct.unpack_from("<QII", header, 72)
        for i in range(count):
            src.seek(start * 512 + i * size)
            entry = src.read(size)
            if not any(entry[:16]):
                continue
            first, last = struct.unpack_from("<QQ", entry, 32)
            src.seek(first * 512 + 1024 + 56)
            if src.read(2) == b"\x53\xef":
                src.seek(first * 512)
                return src.read((last - first + 1) * 512)
    raise ValueError("no EXT4 partition in pristine OpenWrt image")


def base_archive(args, path):
    out = Initrd(path)
    for directory in ("dev", "sys", "proc", "tmp", "run", "var", "etc", "usr/bin", "usr/sbin"):
        out.add(directory, kind=stat.S_IFDIR)
    for alias, target in (("bin", "usr/bin"), ("sbin", "usr/sbin"), ("lib", "usr/lib"),
                          ("lib64", "usr/lib64"), ("var/run", "/run")):
        out.add(alias, target.encode(), stat.S_IFLNK)
    for name, device in (("console", (5, 1)), ("null", (1, 3)), ("random", (1, 8)), ("urandom", (1, 9))):
        out.add("dev/" + name, kind=stat.S_IFCHR, mode=0o666, dev=device)
    native_lib = re.compile(r"^(ld-linux|lib(c\.|m\.|z\.|zstd|bz2|lzma|crypto|ssl|expat|ffi|uuid|python|bpf|elf|cap|mnl|xtables|pcre|selinux|ext2fs|ss\.|com_err|e2p|blkid|readline|tinfo|gcc_s|lz4|kmod|crypt|gcrypt|gpg-error|attr|acl|md\.|bsd|seccomp|tirpc|db-|gdbm|ncurses|atm|unwind|audit|pam|resolv|pthread|dl\.|util|stdc\+\+))")
    required = {"usr/bin/python3.12", "usr/sbin/ip", "usr/bin/ip", "usr/sbin/debugfs", "usr/bin/kmod", "usr/sbin/tc"}
    with tarfile.open(args.ubuntu_rootfs, "r|gz") as tar:
        for member in tar:
            name = member.name.removeprefix("./")
            p = PurePosixPath(name)
            if name not in required and not (
                name.startswith("usr/lib/python3.12/") and "__pycache__" not in p.parts
                or name.startswith("usr/lib64/")
                or str(p.parent) == "usr/lib/x86_64-linux-gnu" and ".so" in p.name and native_lib.match(p.name)
            ):
                continue
            if member.issym():
                out.add(name, member.linkname.encode(), stat.S_IFLNK)
            elif member.isfile():
                out.add(name, tar.extractfile(member).read(), mode=member.mode)
    for file in ("bin/busybox", "lib/libc.so", "lib/libgcc_s.so.1"):
        out.add("usr/" + file, (args.busybox_root / file).read_bytes())
    out.add("usr/lib/ld-musl-x86_64.so.1", b"libc.so", stat.S_IFLNK)
    out.add("usr/bin/insmod", b"kmod", stat.S_IFLNK)
    for applet in "sh grep awk mkdir readlink rmdir cat mount sleep uname ls poweroff".split():
        out.add("usr/bin/" + applet, b"busybox", stat.S_IFLNK)
    available = {p.stem.replace("-", "_"): p for p in args.modules.rglob("*.ko")}
    ordered = []
    def include(name):
        name = name.replace("-", "_")
        if name in ordered or name not in available:
            return
        data = available[name].read_bytes()
        deps = re.search(rb"\0depends=([^\0]*)\0", data)
        if deps:
            for dep in deps.group(1).decode().split(","):
                include(dep)
        out.add("modules/" + name + ".ko", data)
        ordered.append(name)
    for name in ("veth", "sch_netem", "nf_tables", "nft_tproxy", "nft_socket", "nft_fib_inet", "nft_fib_ipv6",
                 "nft_fib_ipv4", "nft_counter", "nft_reject_inet", "nft_ct", "nft_chain_nat", "nft_redir",
                 "nf_flow_table_inet", "nft_flow_offload"):
        include(name)
    if not {"veth", "nft_tproxy"}.issubset(ordered):
        raise ValueError("expected matching OpenWrt veth + nft_tproxy kernel modules")
    out.add("load-modules", ("\n".join("/usr/bin/insmod /modules/" + n + ".ko || exit 1" for n in ordered) + "\n").encode())
    out.add("openwrt.ext4", openwrt_partition(args.openwrt_image), mode=0o444)
    out.finish()


INIT = """#!/bin/sh
exec </dev/console >/dev/console 2>&1
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc && mount -t sysfs sysfs /sys && mount -t tmpfs tmpfs /run &&
mkdir /tmp/openwrt &&
debugfs -R 'rdump / /tmp/openwrt' /openwrt.ext4 &&
sh /load-modules &&
ip link set lo up &&
/usr/bin/python3.12 -u /lab.py run
status=$?
echo WORLD-TRANSPARENT-EXIT=$status
poweroff -f
"""
NFT = """#!/bin/sh
exec /tmp/openwrt/lib/ld-musl-x86_64.so.1 --library-path /tmp/openwrt/lib:/tmp/openwrt/usr/lib /tmp/openwrt/usr/sbin/nft "$@"
"""


def run(args):
    if os.name == "nt":
        env = {**os.environ, "WORLD_LAB_PROJECT": str(args.budget_project or ROOT),
               "WORLD_LAB_BUDGET": str(ROOT / "Infrastructure/Qemu/QemuArtifactBudget.ps1")}
        subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command",
                        "$ErrorActionPreference='Stop'; . $env:WORLD_LAB_BUDGET; "
                        "Assert-QemuArtifactBudget -ProjectRoot $env:WORLD_LAB_PROJECT | Out-Null"],
                       check=True, env=env)
    with tempfile.TemporaryDirectory(prefix="world-transparent-") as tmp:
        work = Path(tmp)
        cache = args.cache or work
        cache.mkdir(exist_ok=True, parents=True)
        inputs = (args.ubuntu_rootfs, args.busybox_root / "bin/busybox", args.openwrt_image, args.modules, Path(__file__))
        signature = "|".join(f"{p.resolve()}:{p.stat().st_mtime_ns}" for p in inputs).encode()
        base = cache / ("lab-base-" + hashlib.sha256(signature).hexdigest()[:16] + ".gz")
        if not base.exists():
            draft = base.with_suffix(".partial")
            base_archive(args, draft)
            os.replace(draft, base)
        direct = getattr(args, "direct_fallback", None)
        direct_udp = getattr(args, "direct_udp_fallback", None)
        h3_client = getattr(args, "h3_client", None)
        h3_origin = getattr(args, "h3_origin", None)
        if (h3_client or h3_origin) and not (h3_client and h3_origin and direct_udp == "candidate"):
            raise ValueError("--h3-client and --h3-origin require --direct-udp-fallback candidate")
        certificates(work, args.openssl, ("*.cdn.test",) if direct or direct_udp else ("localhost",))
        overlay = work / "overlay.gz"
        out = Initrd(overlay)
        dns_udp = getattr(args, "dns_udp_front", None)
        lan_dns = getattr(args, "lan_dns_daemon", None)
        if dns_udp and not args.core:
            raise ValueError("--dns-udp-front requires --core")
        guest = "/lan_dns.py run" if lan_dns else "/dns_udp.py run" if dns_udp else "/lab.py run"
        if direct:
            if not args.core or lan_dns or dns_udp or direct_udp or args.desktop_client or args.world_service:
                raise ValueError("--direct-fallback requires its own suite with --core")
            guest = "/direct_fallback.py " + direct
            out.add("direct_fallback.py", Path(__file__).with_name("world_core_direct_fallback_guest.py").read_bytes())
        if direct_udp:
            if not args.core or lan_dns or dns_udp or direct or args.desktop_client or args.world_service:
                raise ValueError("--direct-udp-fallback requires its own suite with --core")
            udp_suite = Path(__file__).with_name("world_core_udp_direct_fallback_guest.py").read_bytes()
            if h3_client:
                guest = "/direct_h3.py run"
                out.add("direct_h3.py", Path(__file__).with_name("world_core_direct_h3_guest.py").read_bytes())
                out.add("udp_suite.py", udp_suite)
                out.add("h3-client", h3_client.read_bytes())
                out.add("h3-origin", h3_origin.read_bytes())
            else:
                guest = "/direct_udp_fallback.py " + direct_udp
                out.add("direct_udp_fallback.py", udp_suite)
                out.add("quic-v1.initial", client_initial(args.openssl))
        out.add("init", INIT.replace("/lab.py run", guest).encode())
        out.add("usr/bin/nft", NFT.encode())
        out.add("lab.py", Path(__file__).with_name("world_core_transparent_guest.py").read_bytes())
        if lan_dns:
            out.add("lan_dns.py", Path(__file__).with_name("odhcpd_link_dns_guest.py").read_bytes())
            out.add("candidate-odhcpd", lan_dns.read_bytes())
        if dns_udp:
            out.add("dns_udp.py", Path(__file__).with_name("world_core_dns_udp_guest.py").read_bytes())
            out.add("udp_policy.py", Path(__file__).with_name("world_core_udp_policy_guest.py").read_bytes())
            out.add("network-settings.uc", (ROOT / "platform/openwrt/package/elysiumd/files/world-network-settings.uc").read_bytes())
            out.add("world-network.sh", (ROOT / "platform/openwrt/package/elysiumd/files/elysium-world-network.sh").read_bytes().replace(b"\r\n", b"\n"))
            out.add("front-pair", getattr(args, "front_pair", "trojan").encode())
            out.add("quic-v1.initial", client_initial(args.openssl))
            out.add("sing-box", dns_udp.read_bytes())
        out.add("transparent.sh", (ROOT / "platform/openwrt/world-core/transparent.sh").read_bytes().replace(b"\r\n", b"\n"))
        for name in ("ca.pem", "server.pem", "server.key"):
            out.add(name, (work / name).read_bytes(), mode=0o600)
        if args.world_service and not args.core:
            raise ValueError("--world-service requires --core")
        if args.desktop_client:
            if not args.core or dns_udp or lan_dns:
                raise ValueError("--desktop-client requires the TCP transparency suite with --core")
            out.add("desktop-mihomo", args.desktop_client.read_bytes())
        for name, binary in (("world-core", args.core), ("elysium-world", args.world_service)):
            if binary:
                contents = binary.read_bytes()
                out.add(name, contents)
                print(f"Guest {name} SHA-256 {hashlib.sha256(contents).hexdigest()}", flush=True)
        out.finish()
        archive = work / "boot.gz"
        with archive.open("wb") as dest:
            for part in (base, overlay):
                with part.open("rb") as src:
                    shutil.copyfileobj(src, dest)
        command = [args.qemu, "-nodefaults", "-no-reboot", "-display", "none", "-monitor", "none",
                   "-serial", "stdio", "-nic", "none", "-accel", "tcg,thread=multi", "-cpu", "max",
                   "-smp", "2", "-m", "1024", "-kernel", args.kernel, "-initrd", archive,
                   "-append", "console=ttyS0 rdinit=/init panic=-1 loglevel=3"]
        result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=240 if dns_udp or direct_udp else 180)
        log = result.stdout.decode(errors="replace").replace("\r", "")
        print(log)
        return int(result.returncode != 0 or "WORLD-TRANSPARENT-EXIT=0" not in log)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("ubuntu-rootfs", "openwrt-image", "busybox-root", "modules", "kernel", "qemu"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--core", type=Path, help="omit to test the isolated router/fixture bootstrap only")
    parser.add_argument("--direct-fallback", choices=("baseline", "candidate"),
                        help="verify DIRECT TCP failover over transparent ingress and collect connection logs")
    parser.add_argument("--direct-udp-fallback", choices=("baseline", "candidate"),
                        help="verify DIRECT UDP/QUIC first-packet failover over transparent ingress")
    parser.add_argument("--h3-client", type=Path, help="use the Linux HTTP/3 client in the direct UDP candidate suite")
    parser.add_argument("--h3-origin", type=Path, help="use the Linux HTTP/3 origin in the direct UDP candidate suite")
    parser.add_argument("--dns-udp-front", type=Path, help="run dual-stack DNS/UDP regression using a local Linux sing-box binary")
    parser.add_argument("--lan-dns-daemon", type=Path, help="test LAN router DNS advertisements and client renewals in an offline guest")
    parser.add_argument("--front-pair", choices=["trojan", "vless", "hy2-anytls"], default="trojan",
                        help="front transports exercised by the DNS/UDP regression")
    parser.add_argument("--world-service", type=Path, help="exercise the World core-lab entry point")
    parser.add_argument("--desktop-client", type=Path, help="test a local Linux Mihomo binary behind the transparent router")
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--budget-project", type=Path)
    raise SystemExit(run(parser.parse_args()))
