"""Launch a no-NIC QEMU guest with a real Linux browser, reference fronts and local HTTPS origin.

Inputs to --browser-dir: Linux headless Chromium named chromium, its uncompressed
serverless al2023.tar and fonts.tar. --reference is sing-box Linux with QUIC and
AnyTLS inbound support. --h3-origin is the world-core-h3-origin cargo example.
The usual --kernel, --modules, --busybox-root, --ubuntu-rootfs, --openwrt-image,
--qemu and --openssl inputs are shared with world_core_transparent_qemu.py.
The chain, udp-cache and chain-loss modes require --chain-origin built from
world_core_chain_origin.go for Linux amd64. --front-rtt-ms, --landing-rtt-ms
and --site-rtt-ms control the three synthetic links. --evidence saves the raw
measurements after verifying guest completion and the direct-route witnesses.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

sys.dont_write_bytecode = True
import world_core_transparent_qemu as vm


def chain_evidence(lines):
    """Keep browser/wire facts only, from a completed guest with positive bypass controls."""
    result = {"binary_sha256": {}, "rtt_ms": {}, "records": []}
    clean_exit = False
    for line in lines:
        line = line.strip()
        prefix, _, data = line.partition(" ")
        if prefix in ("world-core", "h3-origin", "chain-origin"):
            result["binary_sha256"][prefix] = data
        elif prefix in ("BROWSER", "REFERENCE"):
            result[prefix.lower()] = data
        elif prefix == "FRONT_RTT_MS":
            result["rtt_ms"]["router_front"] = json.loads(data)
        elif prefix == "SEGMENT_RTT":
            left, right, times = data.split(" ", 2)
            result["rtt_ms"][f"{left}/{right}"] = json.loads(times)
        elif prefix in ("CHAIN_PAGE", "CHAIN_UDP", "CHAIN_LOSS", "CHAIN_IDLE", "CHAIN_FAIR", "CHAIN_PATH"):
            record = json.loads(data)
            if prefix == "CHAIN_PAGE" and record["case"] == "hit":
                complete = [r for r in record["timing"] if "transport=tcp" in r
                            and "landing=true" in r and "result=ok" in r]
                if not complete or "standby=hit" not in complete[0]:
                    raise ValueError("first document did not use a preconnected landing")
            result["records"].append(record)
        elif prefix == "CHAIN_WITNESS":
            result["bypass_witness"] = json.loads(data)
        elif line == "WORLD-TRANSPARENT-EXIT=0":
            clean_exit = True
    if not clean_exit or not result["records"] or "bypass_witness" not in result:
        raise ValueError("incomplete chain measurement")
    return result


def archive_browser(base, args):
    archive = vm.Initrd(base)
    archive.add("browser/chrome", (args.browser_dir / "chromium").read_bytes())
    archive.add("sing-box", args.reference.read_bytes())
    for bundle, prefix in (("al2023.tar", "browser"), ("fonts.tar", "browser/fontconfig")):
        with tarfile.open(args.browser_dir / bundle) as tar:
            for member in tar:
                if member.isfile():
                    archive.add(f"{prefix}/{member.name}", tar.extractfile(member).read(), mode=0o644)
    for name in ("libasound.so.2", "libasound.so.2.0.0"):
        extra = args.browser_dir / name
        if extra.is_file():
            archive.add("browser/lib/" + name, extra.read_bytes())
    archive.finish()


def generate_certificates(work, openssl):
    vm.certificates(work, openssl)
    (work / "extensions").write_text("subjectAltName=DNS:localhost,DNS:*.world.test\n"
                                     "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
    subprocess.run([openssl, "x509", "-req", "-in", "server.csr", "-days", "1", "-sha256",
                    "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "server.pem",
                    "-extfile", "extensions"], check=True, capture_output=True, cwd=work)
    pub = subprocess.check_output([openssl, "x509", "-in", str(work / "server.pem"), "-noout", "-pubkey"])
    der = subprocess.run([openssl, "pkey", "-pubin", "-outform", "DER"], input=pub, check=True, capture_output=True).stdout
    return base64.b64encode(hashlib.sha256(der).digest()).decode()


def cached(cache, label, inputs, build):
    signature = hashlib.sha256("|".join(f"{p.resolve()}:{p.stat().st_mtime_ns}" for p in inputs).encode()).hexdigest()[:16]
    dest = cache / f"{label}-{signature}.gz"
    if not dest.is_file():
        with tempfile.TemporaryDirectory(dir=cache) as tmp:
            pending = Path(tmp) / "segment.gz"
            build(pending)
            os.replace(pending, dest)
    return dest


def run(args):
    if args.evidence and args.mode not in ("chain", "chain-loss", "udp-cache", "chain-smoke", "chain-idle", "chain-attribution"):
        raise ValueError("--evidence applies only to chain experiments")
    summary_lines = []
    if os.name == "nt":
        env = {**os.environ, "WORLD_LAB_PROJECT": str(args.budget_project or vm.ROOT),
               "WORLD_LAB_BUDGET": str(vm.ROOT / "Infrastructure/Qemu/QemuArtifactBudget.ps1")}
        subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command",
                        "$ErrorActionPreference='Stop'; . $env:WORLD_LAB_BUDGET; "
                        "Assert-QemuArtifactBudget -ProjectRoot $env:WORLD_LAB_PROJECT | Out-Null"], check=True, env=env)
    with tempfile.TemporaryDirectory(prefix="world-browser-qemu-") as tmp:
        work = Path(tmp)
        cache = args.cache or work
        cache.mkdir(exist_ok=True, parents=True)
        base = cached(cache, "lab-base", (args.ubuntu_rootfs, args.busybox_root / "bin/busybox",
                      args.openwrt_image, args.modules, Path(vm.__file__)), lambda p: vm.base_archive(args, p))
        bundle_inputs = [args.browser_dir / n for n in ('chromium','fonts.tar','al2023.tar','libasound.so.2','libasound.so.2.0.0')]
        browser = cached(cache, "browser-v2", [args.reference, *(p for p in bundle_inputs if p.exists())],
                         lambda p: archive_browser(p, args))
        pin = generate_certificates(work, args.openssl)
        output = vm.Initrd(work / "overlay.gz")
        init = vm.INIT.replace("/usr/bin/python3.12 -u /lab.py run",
                               f"/usr/bin/python3.12 -u /web.py run {args.mode} {args.samples}")
        output.add("init", init.encode())
        output.add("usr/bin/nft", vm.NFT.encode())
        output.add("web.py", Path(__file__).with_name("world_core_browser_guest.py").read_bytes())
        if args.mode in ("chain", "chain-loss", "udp-cache", "chain-smoke", "chain-idle", "chain-attribution"):
            output.add("expected-standby-ms", str(args.expected_standby_ms).encode())
            if args.idle_faults_only:
                output.add("idle-faults-only", b"1")
            if not args.chain_origin:
                raise ValueError("--chain-origin requires the Linux HTTP/2 fixture binary")
            output.add("chain.py", Path(__file__).with_name("world_core_chain_guest.py").read_bytes())
            if args.mode == "chain-attribution":
                output.add("paths.py", Path(__file__).with_name("world_core_path_guest.py").read_bytes())
            origin = args.chain_origin.read_bytes()
            summary_lines.append("chain-origin " + hashlib.sha256(origin).hexdigest())
            print(summary_lines[-1], flush=True)
            output.add("chain-origin", origin)
            output.add("inner-rtts", f"{args.landing_rtt_ms} {args.site_rtt_ms}".encode())
        output.add("lab.py", Path(__file__).with_name("world_core_transparent_guest.py").read_bytes())
        output.add("spki", pin.encode())
        output.add('quic-budget', str(args.quic_budget_ms).encode())
        if args.front_rtt_ms:
            output.add('front-rtt-ms', str(args.front_rtt_ms).encode())
        if args.pass_drop:
            output.add('pass-drop', b'1')
        if args.explicit_refusal:
            output.add('explicit-refusal', b'1')
        if args.front:
            output.add('front-filter', args.front.encode())
        if args.drop_control:
            output.add('drop-control', b'1')
        output.add("transparent.sh", (vm.ROOT / "platform/openwrt/world-core/transparent.sh").read_bytes().replace(b"\r\n", b"\n"))
        for name in ("ca.pem", "server.pem", "server.key"):
            output.add(name, (work / name).read_bytes(), mode=0o600)
        for name, file in (("world-core", args.core), ("h3-origin", args.h3_origin)):
            raw = file.read_bytes()
            summary_lines.append(name + " " + hashlib.sha256(raw).hexdigest())
            print(summary_lines[-1], flush=True)
            output.add(name, raw)
        output.finish()
        boot = work / "boot.gz"
        with boot.open("wb") as dest:
            for segment in (base, browser, work / "overlay.gz"):
                with segment.open("rb") as src:
                    shutil.copyfileobj(src, dest)
        command = [args.qemu, "-nodefaults", "-no-reboot", "-display", "none", "-monitor", "none", "-serial", "stdio",
                   "-nic", "none", "-accel", args.accel, "-cpu", "max" if args.accel.startswith("tcg") else "qemu64",
                   "-smp", "4", "-m", "3072", "-kernel", args.kernel, "-initrd", boot,
                   "-append", "console=ttyS0 rdinit=/init panic=-1 loglevel=3"]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL) as process:
            passed = False
            for line in process.stdout:
                text = line.decode(errors="replace").strip()
                print(text, flush=True)
                passed |= text == "WORLD-TRANSPARENT-EXIT=0"
                if args.evidence and text.startswith(("BROWSER ", "REFERENCE ", "FRONT_RTT_MS ", "SEGMENT_RTT ",
                                                      "CHAIN_", "WORLD-TRANSPARENT-EXIT=")):
                    summary_lines.append(text)
            status = process.wait()
            if passed and status == 0 and args.evidence:
                evidence = chain_evidence(summary_lines)
                args.evidence.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
            return int(not passed or status != 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("kernel", "modules", "busybox-root", "ubuntu-rootfs", "openwrt-image", "qemu", "browser-dir",
                 "reference", "core", "h3-origin"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--budget-project", type=Path)
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--accel", default="tcg,thread=multi")
    parser.add_argument("--mode", choices=("platform", "positive", "full", "failover", "chain", "chain-smoke",
                                           "chain-loss", "udp-cache", "chain-idle", "chain-attribution"), default="full")
    parser.add_argument("--expected-standby-ms", type=int, default=35000,
                        help="Assert the selected binary's spare stream lifetime (r1226: 2200)")
    parser.add_argument("--idle-faults-only", action="store_true",
                        help="Run only peer closure, silence, cross-client ownership and front-loss checks in chain-idle")
    parser.add_argument("--chain-origin", type=Path, help="Static Linux binary built from world_core_chain_origin.go")
    parser.add_argument("--evidence", type=Path, help="Write verified chain measurements to JSON after a clean shutdown")
    parser.add_argument("--landing-rtt-ms", type=int, choices=range(0,1001), metavar="0..1000", default=40)
    parser.add_argument("--site-rtt-ms", type=int, choices=range(0,1001), metavar="0..1000", default=30)
    parser.add_argument("--samples", type=int, default=3, choices=range(1, 11))
    parser.add_argument('--quic-budget-ms',type=int,default=1000,metavar='200..10000')
    parser.add_argument('--front-rtt-ms',type=int,choices=range(2,2001),metavar='2..2000',
                        help='Add this round-trip delay to the simulated router/front link and measure it')
    parser.add_argument('--front',choices=('hysteria2','trojan','anytls'),help='Run a single reference front in a fresh guest')
    subset = parser.add_mutually_exclusive_group()
    subset.add_argument('--drop-control',action='store_true',help='Run only the silent-drop case for each front')
    subset.add_argument('--pass-drop',action='store_true',help='Run the healthy and silent-drop cases for each front')
    subset.add_argument('--explicit-refusal',action='store_true',help='Run only disabled and refused UDP controls')
    raise SystemExit(run(parser.parse_args()))
