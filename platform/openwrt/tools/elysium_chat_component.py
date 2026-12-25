"""Locate and verify the fixed QQ runtime used by the OS image and update builders."""
import argparse
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from elysium_browser_component import FILES, PROJECT, browser_components, file_digest


def component(project):
    record = json.loads((project / "platform/openwrt/package/elysiumd/files/chat-component.json").read_bytes())
    if Path(record["filename"]).name != record["filename"]:
        raise ValueError("Invalid QQ component filename")
    path = project / "platform/openwrt/artifacts/chat" / record["filename"]
    if path.is_symlink() or not path.is_file() or path.stat().st_size != record["bytes"]:
        raise ValueError(f"Verified QQ component required at {path}")
    if file_digest(path) != record["sha256"]:
        raise ValueError(f"QQ component digest differs at {path}")
    return path, record


def release_component(project, receipt, output):
    source, record = component(project)
    if receipt.get("managedChatComponent") != record:
        raise ValueError("QQ component and signed-image inputs differ")
    directory = output / "components"
    directory.mkdir(exist_ok=True)
    sources = [source]
    if "managedChatBrowserComponents" in receipt:
        browser_paths, records = browser_components(project)
        if records != receipt["managedChatBrowserComponents"]:
            raise ValueError("Browser components and source image inputs differ")
        sources.extend(browser_paths)
    for artifact in sources:
        destination = directory / artifact.name
        try:
            os.link(artifact, destination)
        except OSError:
            shutil.copyfile(artifact, destination)
    return sources, record


def stage_factory_seed(root, sources):
    directory = root
    for name in ("applications", "elysium.chat", "components"):
        directory /= name
        directory.mkdir(mode=0o700)
    for source in sources:
        seed = directory / source.name
        shutil.copyfile(source, seed)
        seed.chmod(0o600)


def verify_build(jail, seeds, manifest):
    if jail.is_symlink() or not jail.is_file():
        raise ValueError("Missing native Chat jail")
    with jail.open("rb") as source:
        header = source.read(64)
    if len(header) != 64 or header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\x3e\x00":
        raise ValueError("Invalid native x86-64 Chat jail")
    for kind in ("engine", "worker"):
        path = seeds / f"browser-{kind}.gz"
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Missing browser {kind} seed")
        size, digest = 0, hashlib.sha256()
        with gzip.open(path, "rb") as packed:
            for chunk in iter(lambda: packed.read(1024*1024), b""):
                size += len(chunk)
                if size > manifest[kind+"Bytes"]:
                    raise ValueError(f"Oversized browser {kind} seed")
                digest.update(chunk)
        if size != manifest[kind+"Bytes"] or digest.hexdigest() != manifest[kind+"Sha256"]:
            raise ValueError(f"Incorrect browser {kind} seed")


def verify_image_files(rootfs, sources):
    files = {
        "/etc/init.d/elysium-chat": "elysium-chat.init",
        "/etc/init.d/elysium-chat-prepare": "elysium-chat-prepare.init",
        "/usr/sbin/elysium-qq-service": "elysium-qq-service",
        "/usr/lib/elysium-chat/worker.py": "worker.py",
        "/usr/lib/elysium-chat/chat_media.py": "chat_media.py",
        "/usr/lib/elysium-chat/chat_behavior.py": "chat_behavior.py",
        "/usr/lib/elysium-chat/chat_browser.py": "chat_browser.py",
        "/usr/lib/elysium-chat/chat_browser_network.py": "chat_browser_network.py",
        "/usr/lib/elysium-chat/chat_browser_sidecar.py": "chat_browser_sidecar.py",
        "/usr/lib/elysium-chat/chat_browser_login.py": "chat_browser_login.py",
        "/usr/lib/elysium-chat/chat_browser_payload.py": "chat_browser_payload.py",
        "/usr/lib/elysium-chat/browser-component.json": "chat-browser-component.json",
        "/usr/lib/elysium-chat/browser-runner": "elysium-chat-browser-runner",
        "/usr/lib/elysium-chat/chat_web.py": "chat_web.py",
        "/usr/lib/elysium-chat/chat_social.py": "chat_social.py",
        "/usr/lib/elysium-chat/chat_social_bridge.py": "chat_social_bridge.py",
        "/usr/lib/elysium-chat/chat_social_browser.py": "chat_social_browser.py",
        "/usr/lib/elysium-chat/chat_social_model.py": "chat_social_model.py",
        "/usr/lib/elysium-chat/chat_social_page.js": "chat_social_page.js",
        "/usr/lib/elysium-chat/chat_social_publish.js": "chat_social_publish.js",
        "/usr/lib/elysium-chat/chat_social_qq.py": "chat_social_qq.py",
        "/usr/lib/elysium-chat/chat_social_runtime.py": "chat_social_runtime.py",
        "/usr/lib/elysium-chat/chat_social_service.py": "chat_social_service.py",
        "/usr/lib/elysium-chat/chat_library.py": "chat_library.py",
        "/usr/lib/elysium-chat/chat_turn_tools.py": "chat_turn_tools.py",
        "/usr/lib/elysium-chat/qq-faces.json": "../../../../../packages/contracts/src/qq-faces.json",
        "/usr/lib/elysium-chat/qq-native.py": "qq-native.py",
        "/usr/lib/elysium-chat/native-install": "qq-native-install",
        "/usr/lib/elysium-chat/patch-login.py": "../../../tools/patch-chat-login.py",
        "/usr/lib/elysium-chat/component.json": "chat-component.json",
        "/usr/lib/elysium-chat/seccomp.LICENSE.txt": "chat-seccomp.LICENSE.txt",
        "/usr/share/elysium/applications/elysium.chat.json": "elysium-chat.application.json",
    }
    for path, filename in files.items():
        readback = subprocess.run(["debugfs", "-R", f"cat {path}", str(rootfs)],
                                  check=True, capture_output=True)
        if readback.stdout != (sources / filename).read_bytes():
            raise ValueError(f"Missing or stale QQ package input in image at {path}")
    with tempfile.TemporaryDirectory() as temporary:
        workspace = Path(temporary)
        for name in ("native-jail", "browser-engine.gz", "browser-worker.gz"):
            subprocess.run(["debugfs", "-R", f"dump /usr/lib/elysium-chat/{name} {name}", str(Path(rootfs).resolve())],
                           cwd=workspace, check=True, capture_output=True)
        verify_build(workspace/"native-jail", workspace, json.loads((sources/"chat-browser-component.json").read_bytes()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-build", type=Path, required=True)
    build = parser.parse_args().verify_build
    verify_build(build/"native-jail", build/"chat-browser-seeds", json.loads((PROJECT/FILES/"chat-browser-component.json").read_bytes()))
