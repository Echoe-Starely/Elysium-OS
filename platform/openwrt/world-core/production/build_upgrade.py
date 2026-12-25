"""Build the internal single-system candidate on a verified release filesystem.

Run in a private Linux mount/network namespace. The independent upgrade and
recovery tests decide whether the resulting internal candidate can be released.
"""
import argparse
import base64
import gzip
import hashlib
import io
import subprocess
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import tarfile
import tempfile

CONSOLE_BASE = "786b017f9da6caaf83e6704573f9b74f484d3a1ff63e17364900c1c7daa00de0"
R1225 = "f0cd96407450aca0fcf899cd6cf8990b472827ded76cd64c5938f056854bebd1"
R1226 = "393677a0f78aab3a0510b495ed824210e0939e532b8976b617484ea262dfd7fd"
R1227 = "3e572c2f3b86701686a0bc2910a0ab20cf6998b469ddb95b032d158108230344"
R1228 = "783ad88cfabd727649f411274d035e4903d7dd7b847d0b00cbf57f09ad2c3afc"
R1229 = "c1a500b533bedbc6bbeac0c9c88c45cebdfa6269489fa878bf27a10a977b3219"
R1230 = "4aecc376cbf8758c46092a00be5031b1302835b453fd28f6d2f94c74ae82cabb"
R1231 = "5b7f121f62f517f68fcaacaff3231134c47ff46fa55bb52c4c7f87b6ed8b9f9c"
R1232 = "4e11a7df9eda3bd82f80e96743bc793648ec1f15ac2dbbdc79832ea89abe9853"
R1233 = "1f22c95596d475fdbc3ccee74683583b3f51a75275dabfe1cbde6883d73fb52c"
R1234 = "9809505b3316cc2e42c8d374aa7a8898a214a8f2bfbd502e8c9321f496c74ee3"
ODHCPD = "usr/sbin/odhcpd"
R1226_ODHCPD = "86ec207e19d3a92d215069881e04faaf02105fac032bf001107a3811bd97788e"
DHCP_PACKAGE = "odhcpd-ipv6only"
DHCP_BASE = "2026.06.29~5d7be43f"
DHCP_VERSION = DHCP_BASE + "-r1227"
DHCP_APK = f"{DHCP_PACKAGE}-{DHCP_VERSION}.apk"
DHCP_TESTED_APK = "539c8dd2419aedb1bd98c9232f8e7723440b061c047351cfea8b20efc12f635d"
DHCP_DB = "lib/apk/db/installed"
DHCP_SCRIPTS = "lib/apk/db/scripts.tar.gz"
DHCP_SOURCE = "usr/share/elysium/odhcpd-r1227-source.tar.gz"
WEB = "usr/share/elysium/console/"
META = "etc/elysium/image.json"
DAEMON = "usr/sbin/elysiumd"
WORLD_INIT = "etc/init.d/elysium-world"
WORLD_RUNNER = "usr/sbin/elysium-world-runner"
WORLD_NOFILE_RELEASE = 1250
CORE = "usr/lib/elysium/world/world-core"
NEW_SOCIAL_COMPONENTS = {"usr/lib/elysium-chat/" + name for name in
                          ("chat_social_runtime.py", "chat_social_bridge.py", "chat_social_model.py",
                           "chat_social_qq.py", "chat_social_service.py", "chat_social_browser.py",
                           "chat_social_page.js", "chat_social_publish.js")}
CHAT_FILES = NEW_SOCIAL_COMPONENTS | {"usr/lib/elysium-chat/" + name for name in
              ("native-install", "native-jail", "patch-login.py", "qq-native.py", "worker.py",
               "chat_behavior.py", "chat_turn_tools.py")} | {"usr/sbin/elysium-qq-service"}
SOCIAL_REDO_BASE = 1242
BROWSER_DIR = "usr/lib/elysium-chat/"
BROWSER_SEEDS = {BROWSER_DIR + name for name in ("browser-engine.gz", "browser-worker.gz")}
BROWSER_REQUIRED = BROWSER_SEEDS | {BROWSER_DIR + name for name in
    ("browser-component.json", "browser-runner", "native-jail", "chat_browser.py",
     "chat_browser_login.py", "chat_browser_sidecar.py", "chat_browser_payload.py")}
ACTIVE_CHAT_DEPENDENCIES = BROWSER_REQUIRED | {BROWSER_DIR + name for name in
    ("chat_web.py", "chat_media.py", "chat_social.py", "chat_library.py", "chat_browser_network.py")}
RETIRED_SOCIAL_COMPONENTS = {BROWSER_DIR + name for name in
    ("bili-reader", "x-reader", "chat_bili.py", "chat_bili_account.py", "chat_fish.py",
     "chat_x_account.py", "chat_x_api.py", "chat_x_fish.py", "chat_x_publisher.py",
     "chat_browser_following.py")}


def world_init_contents(script, version):
    """Keep release-specific startup hooks when upgrading an inherited init script."""
    if version < WORLD_NOFILE_RELEASE:
        return script
    declarations = list(re.finditer(rb"(?m)^[ \t]*procd_set_param[ \t]+limits\b([^\r\n]*)", script))
    if len(declarations) != 1:
        raise ValueError("Expected one World service limits declaration")
    declaration = declarations[0]
    current = declaration[1].strip()
    runner_line = re.compile(rb'(?m)^([ \t]*procd_set_param[ \t]+command[ \t]+'
                             rb'/usr/sbin/elysium-world-runner)( --service)?[ \t]*$')
    commands = list(runner_line.finditer(script))
    if len(commands) != 1:
        raise ValueError("Expected one World runner service command")
    command = commands[0]
    append = b'procd_append_param limits nofile="$nofile $nofile"'
    probe = b'if nofile=$(/usr/sbin/elysium-world-runner --nofile-limit); then'
    numeric = re.fullmatch(rb'core="0" nofile="([1-9][0-9]*) ([1-9][0-9]*)"', current)
    if current != b'core="0"' and (not numeric or int(numeric[1]) > int(numeric[2])):
        raise ValueError("Unexpected World service limits in the release input")
    appended = re.findall(rb'(?m)^[ \t]*procd_append_param[ \t]+limits\b[^\r\n]*', script)
    if command[2]:
        if (numeric and not appended) or (current == b'core="0"' and len(appended) == 1
                and appended[0].strip() == append and script.count(probe) == 1):
            return script
        raise ValueError("Unexpected managed World service limits")
    if appended:
        raise ValueError("Unexpected appended World service limits")
    if current in (b'core="0"', b'core="0" nofile="16384 16384"'):
        indent = re.match(rb'[ \t]*', declaration[0])[0]
        lines = [b'procd_set_param limits core="0"', b'local nofile', probe, b'    ' + append, b'fi']
        replacement = b'\n'.join(indent + line for line in lines)
        script = script[:declaration.start()] + replacement + script[declaration.end():]
    # Keep a numeric administrator override intact. The marker also prevents the
    # runner from interpreting a deliberately low limit as an old procd default.
    return runner_line.sub(rb'\1 --service', script, count=1)


def stage_world_service(world_init, payload, version):
    if not world_init.is_file() or world_init.is_symlink():
        raise ValueError("Expected a regular World init script")
    destination = payload / WORLD_INIT
    destination.write_bytes(world_init_contents(world_init.read_bytes(), version))
    destination.chmod(0o755)
    if version < WORLD_NOFILE_RELEASE:
        # stage_world installs the current runner. Historical releases used these exact bytes.
        shutil.copyfile(Path(__file__).with_name("world-runner-r1225.sh"), payload / WORLD_RUNNER)


def valid_chat_paths(components, *, historical=False):
    paths = set(components)
    if not historical and paths & RETIRED_SOCIAL_COMPONENTS:
        return False
    required = CHAT_FILES - NEW_SOCIAL_COMPONENTS if historical else CHAT_FILES | ACTIVE_CHAT_DEPENDENCIES
    return required <= paths and all(
        name in CHAT_FILES or name in BROWSER_REQUIRED or re.fullmatch(r"usr/lib/elysium-chat/[a-z][a-z0-9_-]*(?:\.py)?", name)
        for name in components
    )


def verify_chat(fs, root, components, *, historical=False):
    assert valid_chat_paths(components, historical=historical)
    if not historical:
        assert not any(os.path.lexists(root/name) for name in RETIRED_SOCIAL_COMPONENTS), "retired Chat file present"
        baseline = json.loads(Path(__file__).with_name("native-chat-r1242.json").read_bytes())["components"]
        for name in ("worker.py", "chat_browser.py"):
            path = BROWSER_DIR + name
            assert components[path] != baseline[path], "retired X/B implementation inside " + name
    for name, digest in components.items():
        path = root/name
        assert path.is_file() and not path.is_symlink() and fs.sha(path) == digest, name
    required_browser = BROWSER_REQUIRED
    if historical:
        following = BROWSER_DIR + "chat_browser_following.py"
        reader = BROWSER_DIR + "chat_x_fish.py"
        if following in components or (reader in components and b"browser_following_identity(" in (root/reader).read_bytes()):
            required_browser = BROWSER_REQUIRED | {following, BROWSER_DIR + "chat_browser_network.py"}
    if BROWSER_SEEDS & set(components) or required_browser != BROWSER_REQUIRED:
        assert required_browser <= set(components), "incomplete offline browser dependencies"
        manifest = json.loads((root/BROWSER_DIR/"browser-component.json").read_bytes())
        for kind in ("engine", "worker"):
            expected = manifest[kind+"Bytes"]
            assert 0 < expected <= 512*1024*1024
            total, digest = 0, hashlib.sha256()
            with gzip.open(root/BROWSER_DIR/f"browser-{kind}.gz", "rb") as data:
                while block := data.read(1024*1024):
                    total += len(block)
                    assert total <= expected
                    digest.update(block)
            assert total == expected and digest.hexdigest() == manifest[kind+"Sha256"], kind


def remove_retired_chat(root, destination):
    removed = set()
    for name in RETIRED_SOCIAL_COMPONENTS:
        if os.path.lexists(root/name):
            path = destination(root, name)
            assert path.is_file() and not path.is_symlink(), name
            path.unlink()
            removed.add(name)
    return removed


def chat_release_inputs(fs, parent, inputs, client, web, lock_file, *, target=None):
    """Check the complete Chat assembly or explicitly inherit the previous one."""
    inherited = parent.get("packagedChat")
    previous = parent["manifest"]["releaseCounter"]
    historical = (previous + 1 if target is None else target) <= SOCIAL_REDO_BASE
    if previous >= 1235:
        assert inherited and valid_chat_paths(inherited["components"], historical=True), "missing parent Chat receipt"
    assets = {p.relative_to(web).as_posix(): fs.sha(p) for p in web.rglob("*") if p.is_file()}
    assert not web.is_symlink() and not any(p.is_symlink() for p in web.rglob("*"))
    assert assets == client["assets"], "console file missing or modified"
    if previous < 1234:
        assert client["parent"] == CONSOLE_BASE
        return None
    assert client["parent"] == parent["bundle"]["sha256"]
    if not lock_file.exists():
        assert previous >= 1235 and inherited, "r1235 requires a complete Chat release lock"
        assert fs.sha(inputs/"elysiumd") == parent["packagedDaemonSha256"], "host change requires a release lock"
        assert assets == parent["packagedConsoleAssets"], "console change requires a release lock"
        return None
    chat = json.loads(lock_file.read_bytes())
    assert chat["parentBundleSha256"] == parent["bundle"]["sha256"]
    assert chat["parentDaemonSha256"] == parent["packagedDaemonSha256"]
    assert len(bytes.fromhex(chat["nativeLoginAdapterSha256"])) == 32
    chat_inherited = chat.get("chatInherited") is True
    previous_files = set(chat["parentComponents"])
    components = set(chat["components"])
    assert valid_chat_paths(chat["parentComponents"], historical=True)
    assert valid_chat_paths(chat["components"], historical=historical or chat_inherited)
    assert previous_files - components <= (set() if historical or chat_inherited else RETIRED_SOCIAL_COMPONENTS), "missing retained Chat component"
    if previous == 1234:
        assert previous_files == components == (CHAT_FILES - NEW_SOCIAL_COMPONENTS)
    if inherited:
        assert chat["parentComponents"] == inherited["components"]
    if chat_inherited:
        # Console-only releases may inherit the complete parent Chat layout
        # verbatim: no Chat input, no addition, replacement or retirement.
        assert chat["components"] == chat["parentComponents"] == inherited["components"], "Chat-inherited console release must keep the complete parent Chat layout"
        assert not (inputs/"chat").exists(), "Chat-inherited console release takes no Chat inputs"
        return chat
    assert fs.sha(inputs/"elysiumd") == chat["daemonSha256"], "unexpected management host"
    assert assets == chat["console"], "unexpected console assembly"
    chat_root = inputs/"chat"
    assert not chat_root.is_symlink()
    assert {p.relative_to(chat_root).as_posix() for p in chat_root.rglob("*") if p.is_file() or p.is_symlink()} == components
    verify_chat(fs, chat_root, chat["components"], historical=historical)
    return chat


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def package_records(root):
    records = {}
    for block in (root/DHCP_DB).read_bytes().strip().split(b"\n\n"):
        names = [line[2:] for line in block.splitlines() if line.startswith(b"P:")]
        assert len(names) == 1 and names[0] not in records
        records[names[0]] = block
    target = records.pop(DHCP_PACKAGE.encode())
    return records, target


def verify_package(root, apk, fs, version, binary_digest):
    package = f"{DHCP_PACKAGE}={version}"
    fs.run(apk, "--root", root, "--repositories-file", "/dev/null", "--no-network", "info", "--exists", package)
    _, record = package_records(root)
    checksum = base64.b64encode(bytes.fromhex(binary_digest)[:20])
    # APK v3's installed database stores truncated SHA256 as Q1.
    assert f"V:{version}".encode() in record.splitlines()
    assert b"F:usr/sbin\nR:odhcpd\na:0:0:755\nZ:Q1" + checksum in record
    assert fs.sha(root/ODHCPD) == binary_digest


def script_contents(root, version):
    # APK keys lifecycle hooks by package version and package identity. All
    # other scripts must retain their original name and contents.
    prefix = f"{DHCP_PACKAGE}-{version}.X1"
    scripts = {}
    with tarfile.open(root/DHCP_SCRIPTS, "r:gz") as archive:
        for member in archive:
            assert member.isfile()
            name = member.name
            if name.startswith(prefix):
                digest, separator, hook = name[len(prefix):].partition(".")
                assert separator and len(bytes.fromhex(digest)) == 20
                name = f"{DHCP_PACKAGE}.{hook}"
            data = archive.extractfile(member).read()
            # The frozen r1226 tar contains duplicate identical entries.
            assert scripts.setdefault(name, data) == data
    return scripts


def source_archive(source, official, sdk_info, out):
    files = {name: (source/name).read_bytes() for name in
             ("010-local-dns.patch", "COPYING", "build.sh", "build-package.py", "odhcpd-5d7be43f.tar.gz")}
    official_name = f"{DHCP_PACKAGE}-{DHCP_BASE}-r1.apk"
    files[official_name] = official.read_bytes()
    files["BUILD.txt"] = (
        f"OpenWrt x86/64 SDK: {sdk_info['filename']}\nSDK SHA-256: {sdk_info['sha256']}\n"
        f"Set SDK to the extracted SDK directory. From this directory run:\n"
        f'python3 build-package.py "$SDK" {official_name} {DHCP_APK}\n'
        f"Expected APK SHA-256: {DHCP_TESTED_APK}\n"
    ).encode()
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, data in sorted(files.items()):
                entry = tarfile.TarInfo(name)
                entry.mode = 0o755 if name == "build.sh" else 0o644
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
    out.chmod(0o644)


def stage_odhcpd(fs, tree, base, root, tmp, payload, args):
    source = Path(__file__).resolve().parents[2]/"odhcpd"
    sdk = args.odhcpd_sdk.resolve(strict=True)
    apk = sdk/"staging_dir/host/bin/apk"
    official = args.odhcpd_official_apk.resolve(strict=True)
    tested = args.inputs/DHCP_APK
    assert fs.sha(tested) == DHCP_TESTED_APK
    rebuilt = tmp/DHCP_APK
    fs.run("python3", source/"build-package.py", sdk, official, rebuilt)
    assert fs.sha(rebuilt) == DHCP_TESTED_APK
    binary_digest = fs.sha(args.inputs/"odhcpd")
    db_paths = (ODHCPD, DHCP_DB, DHCP_SCRIPTS)

    # Let the matching OpenWrt APK solver operate on a disposable duplicate.
    # Only its verified binary and two databases are staged into the image.
    # In particular, apk add FILE writes an exact-content lock to /etc/apk/world.
    scratch_image = tmp/"dhcp-apk.ext4"
    fs.run("cp", "--sparse=always", base, scratch_image)
    with fs.mounted(scratch_image, root, read_only=False):
        verify_package(root, apk, fs, DHCP_BASE + "-r1", R1226_ODHCPD)
        before = fs.tree(root)
        other_records, _ = package_records(root)
        scripts = script_contents(root, DHCP_BASE + "-r1")
        wanted = (root/"etc/apk/world").read_text().splitlines()
        fs.run(apk, "--root", root, "--repositories-file", "/dev/null", "--no-network",
               "--no-cache", "--no-logfile", "--allow-untrusted", "add", "--no-scripts", rebuilt)
        verify_package(root, apk, fs, DHCP_VERSION, binary_digest)
        assert other_records == package_records(root)[0]
        updated_scripts = script_contents(root, DHCP_VERSION)
        changed_scripts = {name for name in scripts.keys() | updated_scripts.keys()
                           if scripts.get(name) != updated_scripts.get(name)}
        # r1226's installed DB had already discarded the install-time hook.
        # APK restores it from the upstream lifecycle scripts in the new APK.
        install_hook = DHCP_PACKAGE + ".post-install"
        assert changed_scripts == {install_hook} and install_hook not in scripts, sorted(changed_scripts)
        selected = (root/"etc/apk/world").read_text().splitlines()
        assert wanted.count(DHCP_PACKAGE) == 1
        assert wanted == [DHCP_PACKAGE if line.startswith(DHCP_PACKAGE + "><Q1") else line for line in selected]
        after = fs.tree(root)
        assert before.keys() == after.keys()
        # APK may re-create a file or update its timestamp. No such incidental
        # changes are copied into the release image.
        def semantic(entry):
            attrs, content = entry
            return attrs[:3], attrs[6:], content
        diff = {name for name in before if semantic(before[name]) != semantic(after[name])}
        assert diff == {*db_paths, "etc/apk/world"}, diff
        for name in db_paths:
            assert before[name][0][:3] == after[name][0][:3]
            target = payload/name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root/name, target)
            target.chmod(stat.S_IMODE(before[name][0][0]))
    scratch_image.unlink()
    sdk_info = json.loads((tree/"platform/openwrt/profiles/n5105/profile.json").read_bytes())["buildBaseline"]["artifacts"]["sdk"]
    source_archive(source, official, sdk_info, payload/DHCP_SOURCE)
    return dict(name=DHCP_PACKAGE, version=DHCP_VERSION, apkSha256=DHCP_TESTED_APK,
                binarySha256=binary_digest, sourceArchive="/"+DHCP_SOURCE,
                sourceArchiveSha256=fs.sha(payload/DHCP_SOURCE),
                packageDatabaseSha256={name: fs.sha(payload/name) for name in (DHCP_DB, DHCP_SCRIPTS)})


def stage_socket_modules(tree, temp, payload):
    """Extract kernel payloads from the same digest-pinned SDK used by r1224."""
    profile = json.loads((tree/"platform/openwrt/profiles/n5105/profile.json").read_bytes())["buildBaseline"]
    sdk = profile["artifacts"]["sdk"]
    archive = tree/".tmp/openwrt-sdk/downloads"/sdk["filename"]
    if subprocess.check_output(["sha256sum", archive],text=True).split()[0] != sdk["sha256"]:
        raise ValueError("unexpected OpenWrt SDK archive")
    version = profile["kernel"]
    assert version == "6.12.94" and profile["architecture"]=="x86_64"
    prefix = sdk["filename"].removesuffix(".tar.zst")+"/build_dir/target-x86_64_musl/linux-x86_64/linux-"+version+"/net/"
    modules = ["ipv4/netfilter/nf_socket_ipv4", "ipv6/netfilter/nf_socket_ipv6", "netfilter/nft_socket"]
    location = payload/"lib/modules"/version
    location.mkdir(parents=True,exist_ok=True)
    for mod in modules:
        dest = location/(Path(mod).name+".ko")
        with dest.open("xb") as out:
            subprocess.run(["tar","--zstd","-xOf",archive,prefix+mod+".ko"],stdout=out,check=True)
        if not dest.stat().st_size or b"vermagic="+version.encode() not in dest.read_bytes():
            raise ValueError("kernel module version mismatch")
        dest.chmod(0o644)
    autoload = payload/"etc/modules.d/61-world-socket"
    autoload.parent.mkdir(parents=True, exist_ok=True)
    autoload.write_text("nf_socket_ipv4\nnf_socket_ipv6\nnft_socket\n")
    return {p.name: subprocess.check_output(["sha256sum", p],text=True).split()[0] for p in location.iterdir()}


def verify_inherited_odhcpd(fs, root, parent):
    package = parent["packagedOdhcpd"]
    assert (package["name"], package["version"], package["apkSha256"]) == (
        DHCP_PACKAGE, DHCP_VERSION, DHCP_TESTED_APK)
    assert package["binarySha256"] == parent["packagedOdhcpdSha256"]
    assert package["sourceArchive"] == "/" + DHCP_SOURCE
    assert set(package["packageDatabaseSha256"]) == {DHCP_DB, DHCP_SCRIPTS}
    expected = {ODHCPD: package["binarySha256"], DHCP_SOURCE: package["sourceArchiveSha256"],
                **package["packageDatabaseSha256"]}
    for relative, digest in expected.items():
        assert fs.sha(root / relative) == digest, relative
    _, record = package_records(root)
    assert f"V:{DHCP_VERSION}".encode() in record.splitlines()
    checksum = base64.b64encode(bytes.fromhex(package["binarySha256"])[:20])
    assert b"F:usr/sbin\nR:odhcpd\na:0:0:755\nZ:Q1" + checksum in record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-tree", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--candidate-directory", type=Path, required=True)
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument("--from-r1225", type=Path, metavar="BUNDLE",
                        help="Build r1226 on the signed native single-system r1225 image")
    baseline.add_argument("--from-r1226", type=Path, metavar="BUNDLE",
                          help="Build r1227 on the signed r1226 image using the tested odhcpd APK and binary in --inputs")
    baseline.add_argument("--from-r1227", type=Path, metavar="BUNDLE",
                          help="Build r1228 on the signed r1227 image, preserving its DNS and APK assets")
    baseline.add_argument("--from-r1228", type=Path, metavar="BUNDLE",
                          help="Build r1229 on the signed r1228 single-system image")
    baseline.add_argument("--from-r1229", type=Path, metavar="BUNDLE",
                          help="Build r1230 on the signed r1229 single-system image")
    baseline.add_argument("--from-r1230", type=Path, metavar="BUNDLE",
                          help="Build r1231 on the signed r1230 single-system image")
    baseline.add_argument("--from-r1231", type=Path, metavar="BUNDLE",
                          help="Build r1232 on the signed r1231 single-system image")
    baseline.add_argument("--from-r1232", type=Path, metavar="BUNDLE",
                          help="Build r1233 on the signed r1232 single-system image")
    baseline.add_argument("--from-r1233", type=Path, metavar="BUNDLE",
                          help="Build r1234 on the signed r1233 single-system image")
    baseline.add_argument("--from-r1234", type=Path, metavar="BUNDLE",
                          help="Build r1235 with the validated native Chat release inputs")
    baseline.add_argument("--from-release", type=Path, metavar="BUNDLE",
                          help="Build the next release on a published r1235 or later Chat-capable image")
    parser.add_argument("--target", type=int, metavar="RELEASE",
                        help="Override the target release counter when it is not the parent plus one")
    parser.add_argument("--odhcpd-sdk", type=Path, help="Extracted OpenWrt 25.12.5 x86_64 SDK, for r1227")
    parser.add_argument("--odhcpd-official-apk", type=Path, help="Official r1226 odhcpd-ipv6only r1 APK, for r1227")
    args = parser.parse_args()
    if args.from_r1226 and not (args.odhcpd_sdk and args.odhcpd_official_apk):
        parser.error("--from-r1226 requires --odhcpd-sdk and --odhcpd-official-apk")
    if not args.from_r1226 and (args.odhcpd_sdk or args.odhcpd_official_apk):
        parser.error("odhcpd packaging parameters require --from-r1226")
    assert __debug__ and os.geteuid() == 0
    assert all(os.readlink("/proc/self/ns/"+n) != os.readlink("/proc/1/ns/"+n) for n in ("mnt","net"))
    tree = args.release_tree.resolve()
    stage = args.candidate_directory.resolve()
    old = module(Path(__file__).with_name("legacy-image-helpers.py"), "old_release")
    fs, bundles = old.old, old.bundle
    system = module(Path(__file__).resolve().parents[2]/"tools/Build-ElysiumImage.py", "image_builder")
    source = tree/".tmp/world-r1224/signed/Elysium-OS-x86-64-r1224-Single-Update.elyupd"
    previous = 1224
    receipt = tree/"Documentation/Development/Images/20261125-r1224-world/firmware-readback.json"
    pin = CONSOLE_BASE
    if args.from_release:
        source = args.from_release.resolve(strict=True)
        name = re.fullmatch(r"Elysium-OS-x86-64-r(\d+)-Single-Update\.elyupd", source.name)
        assert name and int(name[1]) >= 1235, "expected a published r1235 or later image"
        previous = int(name[1])
        evidence = Path(__file__).resolve().parents[4] / "Documentation/Development/Images"
        receipts = list(evidence.glob(f"*-r{previous}-*/firmware-readback.json"))
        assert len(receipts) == 1, "expected one published parent firmware readback"
        receipt = receipts[0]
        published = json.loads(receipt.read_bytes())
        assert published["bundle"]["filename"] == source.name and published["packagedChat"]
        pin = published["bundle"]["sha256"]
    elif args.from_r1234:
        previous = 1234
        pin = R1234
        source = args.from_r1234.resolve(strict=True)
        receipt = Path(__file__).resolve().parents[4] / "Documentation/Development/Images/20261127-r1234-world/firmware-readback.json"
    elif args.from_r1233:
        previous = 1233
        pin = R1233
        source = args.from_r1233.resolve(strict=True)
        receipt = Path(__file__).resolve().parents[4] / "Documentation/Development/Images/20261126-r1233-world/firmware-readback.json"
    elif args.from_r1232:
        previous = 1232
        pin = R1232
        source = args.from_r1232.resolve(strict=True)
        receipt = Path(__file__).resolve().parents[4] / "Documentation/Development/Images/20261126-r1232-world/firmware-readback.json"
    elif args.from_r1231:
        previous = 1231
        pin = R1231
        source = args.from_r1231.resolve(strict=True)
        receipt = Path(__file__).resolve().parents[4] / "Documentation/Development/Images/20261126-r1231-world/firmware-readback.json"
    elif args.from_r1230:
        previous = 1230
        pin = R1230
        source = args.from_r1230.resolve(strict=True)
        receipt = Path(__file__).resolve().parents[4] / "Documentation/Development/Images/20261126-r1230-world/firmware-readback.json"
    elif args.from_r1229:
        previous = 1229
        pin = R1229
        source = args.from_r1229.resolve(strict=True)
        receipt = Path(__file__).resolve().parents[4] / "Documentation/Development/Images/20261126-r1229-world/firmware-readback.json"
    elif args.from_r1228:
        previous = 1228
        pin = R1228
        source = args.from_r1228.resolve(strict=True)
        receipt = Path(__file__).resolve().parents[4] / "Documentation/Development/Images/20261125-r1228-world/firmware-readback.json"
    elif args.from_r1227:
        previous = 1227
        pin = R1227
        source = args.from_r1227.resolve(strict=True)
        receipt = Path(__file__).resolve().parents[4] / "Documentation/Development/Images/20261125-r1227-world/firmware-readback.json"
    elif args.from_r1226:
        previous = 1226
        pin = R1226
        source = args.from_r1226.resolve(strict=True)
        receipt = Path(__file__).resolve().parents[4] / "Documentation/Development/Images/20261125-r1226-world/firmware-readback.json"
    elif args.from_r1225:
        previous = 1225
        pin = R1225
        source = args.from_r1225.resolve(strict=True)
        receipt = Path(__file__).resolve().parents[4] / "Documentation/Development/Images/20261125-r1225-world-native/firmware-readback.json"
    parent = json.loads(receipt.read_bytes())
    version = previous + 1
    if args.target is not None:
        assert args.from_release, "--target requires --from-release"
        assert 1235 <= args.target and previous < args.target, "target must be a newer release counter"
        version = args.target
    bundle_name = f"Elysium-OS-x86-64-r{version}-Single-Update.elyupd"
    assert parent["verified"] and parent["bundle"]["sha256"] == pin
    assert parent["manifest"]["releaseCounter"] == previous
    assert parent["manifest"]["layout"] == "elysium-single-v1-development"
    inherited_chat = parent.get("packagedChat")
    pub = (tree/".tmp/qq-login-r1202/candidate-01/public-key.bin").read_bytes()
    key = Path.home()/".cache/elysium-system-update-keys/development.pem"
    st = key.lstat()
    assert stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1 and not st.st_mode & 0o077
    assert fs.sha_bytes(pub) == fs.TRUST_ID == parent["manifest"]["keyId"]
    # OpenSSL stdout is binary here; leave diagnostics on stderr.
    assert subprocess.check_output(["openssl","pkey","-in",key,"-pubout","-outform","DER"]) == bytes.fromhex("302a300506032b6570032100")+pub
    stage.mkdir(parents=True, exist_ok=True)
    assert not any((stage/f).exists() for f in (bundle_name, bundle_name+".sha256", "verified.json"))
    client = json.loads((stage.parent/"console.json").read_bytes())
    web = stage.parent / client["dir"]
    assert web.resolve().parent == stage.parent
    chat = chat_release_inputs(fs, parent, args.inputs, client, web, Path(__file__).with_name(f"native-chat-r{version}.json"),
                               target=version)
    removed = set()
    with tempfile.TemporaryDirectory(dir="/dev/shm",prefix="world-native-") as scratch, tempfile.TemporaryDirectory(dir=stage) as queue:
        tmp, queue = Path(scratch), Path(queue)
        for n in ("source","verify","root","payload","inputs"):
            (tmp/n).mkdir()
        base = bundles.verified_bundle(source,parent,pub,tmp/"source")
        root, payload, inputs = tmp/"root", tmp/"payload", tmp/"inputs"
        with fs.mounted(base,root,read_only=True):
            before = fs.tree(root)
            metadata = json.loads((root/META).read_bytes())
            assert metadata["package"]["version"] == f"0.1.0-r{previous}"
            assert metadata["world"] == parent["packagedWorld"]
            if chat:
                verify_chat(fs, root, chat["parentComponents"], historical=True)
                assert fs.sha(root/DAEMON) == chat["parentDaemonSha256"]
                assert {n:fs.sha(root/WEB/n) for n in parent["packagedConsoleAssets"]} == parent["packagedConsoleAssets"]
            elif inherited_chat:
                verify_chat(fs, root, inherited_chat["components"], historical=True)
            if previous >= 1227:
                verify_inherited_odhcpd(fs, root, parent)
                assert set(parent["packagedWorld"]["socketModules"]) == {"nf_socket_ipv4.ko", "nf_socket_ipv6.ko", "nft_socket.ko"}
                assert (root/"etc/modules.d/61-world-socket").read_text().splitlines() == ["nf_socket_ipv4", "nf_socket_ipv6", "nft_socket"]
            if args.from_r1226 and fs.sha(root/ODHCPD) != R1226_ODHCPD:
                raise ValueError("unexpected odhcpd in r1226 image")
            for name in system.GEO_DATA:
                shutil.copyfile(root/"usr/lib/elysium/world"/name, inputs/name)
            for p in root.rglob("*"):
                if "mihomo" in p.name.lower():
                    legacy = p.relative_to(root).as_posix()
                    assert legacy.startswith(("usr/share/elysium/world/","usr/lib/elysium/world/")) and p.is_file() and not p.is_symlink()
                    removed.add(legacy)
            if previous == 1224:
                assert "usr/lib/elysium/world/mihomo" in removed
            else:
                assert not removed
                for ko, digest in parent["packagedWorld"]["socketModules"].items():
                    assert fs.sha(root/"lib/modules/6.12.94"/ko) == digest
        for n in system.WORLD_BINARIES:
            shutil.copyfile(args.core if n == "world-core" else args.inputs/n, inputs/n)
        metadata["world"] = system.stage_world(inputs,payload)
        metadata["world"]["socketModules"] = (stage_socket_modules(tree,tmp,payload) if previous == 1224
                                              else parent["packagedWorld"]["socketModules"])
        metadata["package"]["version"] = f"0.1.0-r{version}"
        (payload/META).parent.mkdir(parents=True,exist_ok=True)
        (payload/META).write_text(json.dumps(metadata,ensure_ascii=False,indent=2)+"\n")
        shutil.copyfile(args.inputs/"elysiumd",payload/DAEMON)
        (payload/DAEMON).chmod(0o755)
        stage_world_service(args.inputs/"elysium-world.init", payload, version)
        if chat and not chat.get("chatInherited"):
            for name in chat["components"]:
                dest = payload/name
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(args.inputs/"chat"/name, dest)
                dest.chmod(stat.S_IMODE(before[name][0][0]) if name in before else
                           (0o644 if name.endswith((".py", ".js", ".gz", ".json")) else 0o755))
            if args.from_r1234:
                assert metadata["world"] == parent["packagedWorld"]
        if args.from_r1226:
            dhcp_package = stage_odhcpd(fs, tree, base, root, tmp, payload, args)
        assert b"INTERP" not in fs.run("readelf","-W","-l",payload/DAEMON)
        shutil.copytree(web,payload/WEB)
        replacements={p.relative_to(payload).as_posix():p for p in payload.rglob("*") if p.is_file()}
        removed.update(WEB+n for n in parent["packagedConsoleAssets"] if n not in client["assets"])
        image=tmp/"candidate.ext4"
        fs.run("cp","--sparse=always",base,image)
        with fs.mounted(image,root,read_only=False):
            for name in removed:
                old.destination(root,name).unlink()
            if chat and version > SOCIAL_REDO_BASE and not chat.get("chatInherited"):
                removed.update(remove_retired_chat(root, old.destination))
            for name,src in replacements.items():
                dest=old.destination(root,name)
                assert dest.parent.is_dir()
                if dest.exists():
                    attrs=dest.lstat()
                    assert stat.S_ISREG(attrs.st_mode) and attrs.st_nlink==1 and attrs.st_uid==0
                if not dest.exists() or fs.sha(dest)!=fs.sha(src):
                    shutil.copyfile(src,dest)
                mode = 0o644 if name.startswith(WEB) or name == META else stat.S_IMODE(src.stat().st_mode)
                dest.chmod(mode)
        fs.run("e2fsck","-fn",image)
        assert fs.filesystem_geometry(base)==fs.filesystem_geometry(image)
        with fs.mounted(image,root,read_only=True):
            after=fs.tree(root)
            assert all("mihomo" not in Path(n).name.lower() for n in after)
            assert all(after[n][1]==fs.sha(src) for n,src in replacements.items())
            if chat or inherited_chat:
                verify_chat(fs, root, (chat or inherited_chat)["components"],
                            historical=chat is None or version <= SOCIAL_REDO_BASE or chat.get("chatInherited") is True)
            if args.from_r1226:
                verify_package(root, args.odhcpd_sdk.resolve()/"staging_dir/host/bin/apk", fs,
                               DHCP_VERSION, dhcp_package["binarySha256"])
                assert before["etc/apk/world"] == after["etc/apk/world"]
            if previous >= 1227:
                verify_inherited_odhcpd(fs, root, parent)
                for name in (ODHCPD, DHCP_SOURCE, DHCP_DB, DHCP_SCRIPTS, "etc/apk/world", "etc/modules.d/61-world-socket",
                             *("lib/modules/6.12.94/" + ko for ko in parent["packagedWorld"]["socketModules"])):
                    assert before[name] == after[name], name
            for link,target in (("S19elysium-world-guard","elysium-world-guard"),("S96elysium-world","elysium-world")):
                assert (root/"etc/rc.d"/link).resolve() == root/"etc/init.d"/target
            for name in (CORE,DAEMON,*system.WORLD_BINARIES.values()):
                assert b"INTERP" not in fs.run("readelf","-W","-l",root/name)
        changed={n for n in before.keys()|after.keys() if before.get(n)!=after.get(n)}
        permitted=set(replacements)|removed
        if args.from_r1233:
            assert changed & permitted == {META, DAEMON, "usr/sbin/elysium-world-native"}
        if args.from_r1234:
            old_web, new_web = parent["packagedConsoleAssets"], chat["console"]
            ui_diff = {WEB+n for n in old_web.keys() | new_web.keys() if old_web.get(n) != new_web.get(n)}
            assert changed & permitted == {META, DAEMON, *chat["components"], *ui_diff}
            for n in chat["components"]:
                assert before[n][0][:5] == after[n][0][:5] and before[n][0][6:] == after[n][0][6:], n
        for n in changed-permitted:
            assert n in before and n in after and stat.S_ISDIR(before[n][0][0]), n
            assert any(Path(n) == Path(affected).parent for affected in permitted), n
            assert before[n][0][:5] == after[n][0][:5] and before[n][0][6:] == after[n][0][6:], n
        manifest=dict(parent["manifest"],version=f"0.1.0-r{version}",releaseCounter=version,
                      rootfs={"bytes":image.stat().st_size,"sha256":fs.sha(image)})
        assert manifest["rootfs"]["bytes"]==parent["manifest"]["rootfs"]["bytes"]
        encoded=json.dumps(manifest,sort_keys=True,separators=(",",":")).encode()
        message=tmp/"sign"
        message.write_bytes(fs.DOMAIN+encoded)
        sig=subprocess.check_output(["openssl","pkeyutl","-sign","-rawin","-inkey",key,"-in",message])
        assert len(sig)==64
        dest=queue/bundle_name
        with source.open("rb") as src,dest.open("xb") as out:
            assert src.read(8)==fs.MAGIC
            n=struct.unpack("<I",src.read(4))[0]
            src.seek(64+n,1)
            kernel=src.read(manifest["kernel"]["bytes"])
            assert fs.sha_bytes(kernel)==manifest["kernel"]["sha256"]
            out.write(fs.MAGIC+struct.pack("<I",len(encoded))+sig+encoded+kernel)
            with image.open("rb") as stream:
                shutil.copyfileobj(stream,out,1024*1024)
            out.flush()
            os.fsync(out.fileno())
        receipt=dict(verified=True,manifest=manifest,manifestSha256=fs.sha_bytes(encoded),
                     bundle=dict(filename=bundle_name,bytes=dest.stat().st_size,sha256=fs.sha(dest)),
                     parentBundleSha256=pin,packagedWorld=metadata["world"],packagedConsoleAssets=client["assets"],
                     packagedDaemonSha256=after[DAEMON][1],removed=sorted(removed),
                     changedFilesystemFiles={"/"+n:{"before":before.get(n,(None,None))[1],"after":after.get(n,(None,None))[1]} for n in sorted(changed&permitted)})
        if args.from_r1226:
            receipt["packagedOdhcpdSha256"] = after[ODHCPD][1]
            receipt["packagedOdhcpd"] = dhcp_package
            assert receipt["packagedOdhcpdSha256"] != R1226_ODHCPD
        if previous >= 1227:
            receipt["packagedOdhcpdSha256"] = parent["packagedOdhcpdSha256"]
            receipt["packagedOdhcpd"] = parent["packagedOdhcpd"]
        if chat or inherited_chat:
            receipt["packagedChat"] = {"components": (chat or inherited_chat)["components"],
                                       "nativeLoginAdapterSha256": (chat or inherited_chat)["nativeLoginAdapterSha256"]}
        check=bundles.verified_bundle(dest,receipt,pub,tmp/"verify")
        with fs.mounted(check,root,read_only=True):
            assert fs.tree(root)==after
        fs.save(queue/"verified.json",receipt)
        (queue/(bundle_name+".sha256")).write_text(receipt["bundle"]["sha256"]+"  "+bundle_name+"\n")
        for n in (bundle_name,"verified.json",bundle_name+".sha256"):
            os.link(queue/n,stage/n)
        print("Internal candidate signature and filesystem verified:",receipt["bundle"]["sha256"],flush=True)


if __name__=="__main__":
    main()
