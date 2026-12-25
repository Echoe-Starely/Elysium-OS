"""Prepare and validate the offline browser payloads consumed by native Chat."""
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path


PROJECT = (Path(__file__).resolve().parent / "../../..").resolve()
FILES = Path("platform/openwrt/package/elysiumd/files")
ARTIFACTS = Path("platform/openwrt/artifacts/chat")


def file_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def legacy_fingerprint(source):
    inputs = {"Cargo.toml", "Cargo.lock", "src-tauri/Cargo.toml", "deploy/Dockerfile",
              "deploy/firefox-private-socket.py", "deploy/FIREFOX-NOTICE.txt", ".dockerignore"}
    for pattern in ("crates/**/*", "assets/characters/elysia/*-three-view.png"):
        inputs.update(p.relative_to(source).as_posix() for p in source.glob(pattern) if p.is_file())
    digest = hashlib.sha256()
    for name in sorted(inputs):
        path = source / name
        if path.is_symlink():
            raise ValueError(f"Unexpected symbolic link in browser build input: {name}")
        raw = path.read_bytes()
        if path.suffix.lower() in (".py", ".txt", ".rs", ".toml", ".lock", ".md", ".json", ".sh", ".sql", "") or name == ".dockerignore":
            raw = raw.replace(b"\r\n", b"\n")
        digest.update(name.encode() + b"\0" + hashlib.sha256(raw).digest())
    return digest.hexdigest()


def verified(project, name, path, manifest):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Missing browser {name}: {path}")
    size = path.stat().st_size
    sha = file_digest(path)
    if size != manifest[name+"Bytes"] or sha != manifest[name+"Sha256"]:
        raise ValueError(f"Incorrect bytes or SHA-256 in {path}")
    if name == "engine":
        spec = importlib.util.spec_from_file_location("chat_browser_payload", project / FILES / "chat_browser_payload.py")
        payload = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(payload)
        if payload.inspect_archive(path) != manifest["engineTree"]:
            raise ValueError("Incorrect Firefox file tree")
    return {"filename":path.name, "bytes":size, "sha256":sha}


def docker_command():
    requested = os.environ.get("ELYSIUM_CHAT_DOCKER")
    candidates = [requested] if requested else [shutil.which("docker"), shutil.which("docker.exe")]
    if os.name == "nt" and not requested:
        candidates.extend(str(Path(root)/tail) for root, tail in (
            (os.environ.get("LOCALAPPDATA"), "Programs/DockerDesktop/resources/bin/docker.exe"),
            (os.environ.get("ProgramFiles"), "Docker/Docker/resources/bin/docker.exe")) if root)
    for binary in dict.fromkeys(candidates):
        if not binary or not Path(binary).is_file():
            continue
        options = [[binary]]
        if binary.lower().endswith(".exe") and not os.environ.get("DOCKER_HOST"):
            options.insert(0, [binary, "-H", "npipe:////./pipe/dockerDesktopLinuxEngine"])
        for command in options:
            check = subprocess.run(command + ["info","--format","{{.OSType}}"], capture_output=True, text=True)
            if check.returncode == 0 and check.stdout.strip() == "linux":
                return command
    raise ValueError("A Linux Docker engine or ELYSIUM_CHAT_BROWSER_COMPONENTS directory is required to prepare browser inputs")


def docker_path(command, path):
    if os.name != "nt" and command[0].lower().endswith(".exe"):
        return subprocess.check_output(["wslpath","-w",str(path)],text=True).strip()
    return str(path)


def has_image(docker, image):
    return subprocess.run([*docker, "image", "inspect", image], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode == 0


def check_source(source, manifest):
    if not source.is_dir() or legacy_fingerprint(source) != manifest["legacyBuildInputsSha256"]:
        raise ValueError("Matching 0.1.56 browser build inputs are required. Provide the ELYSIUM_CHAT_LEGACY_SOURCE checkout or verified component files.")


def restore_engine_times(archive, time_groups):
    # The upstream private socket adapter recreates omni.ja using ZIP's wall clock.
    # Restore both timestamp copies to the verified release without recompressing resources.
    with archive.open("r+b") as stream:
        with zipfile.ZipFile(stream) as packed:
            entries = packed.infolist()
            central = packed.start_dir
        if sum(count for count, _ in time_groups) != len(entries):
            raise ValueError("Unexpected Firefox resource count")
        items = iter(entries)
        for count, timestamp in time_groups:
            when = datetime.fromisoformat(timestamp)
            stamp = struct.pack("<HH", when.hour << 11 | when.minute << 5 | when.second // 2,
                                (when.year - 1980) << 9 | when.month << 5 | when.day)
            for _ in range(count):
                entry = next(items)
                stream.seek(central)
                header = stream.read(46)
                stream.seek(entry.header_offset)
                if header[:4] != b"PK\x01\x02" or stream.read(4) != b"PK\x03\x04":
                    raise ValueError("Invalid Firefox resource metadata")
                stream.seek(entry.header_offset + 10)
                stream.write(stamp)
                stream.seek(central + 12)
                stream.write(stamp)
                central += 46 + sum(struct.unpack_from("<3H", header, 28))


def engine_image(docker, project, source, manifest, temporary):
    image = manifest["engineSource"]
    if has_image(docker, image):
        return image
    check_source(source, manifest)
    context = temporary / "engine-source"
    (context / "deploy").mkdir(parents=True)
    for name in ("firefox-private-socket.py", "FIREFOX-NOTICE.txt"):
        shutil.copyfile(source / "deploy" / name, context / "deploy" / name)
    shutil.copyfile(Path(__file__), context / "prepare.py")
    shutil.copyfile(project / FILES / "chat-browser-component.json", context / "metadata.json")
    lines = (source / "deploy/Dockerfile").read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("FROM ") and line.endswith(" AS qq-browser"))
    stop = next((i for i in range(start+1, len(lines)) if lines[i].startswith("FROM ")), len(lines))
    lines = lines[start:stop] + ["COPY prepare.py metadata.json /usr/local/lib/elysium/",
                                 "RUN python3 /usr/local/lib/elysium/prepare.py --restore-engine-times /opt/elysium/firefox/omni.ja /usr/local/lib/elysium/metadata.json"]
    (context / "Dockerfile").write_bytes(("\n".join(lines)+"\n").encode())
    iid = temporary / "firefox-image-id"
    subprocess.run([*docker, "build", "--platform", "linux/amd64", "--target", "qq-browser", "--iidfile", docker_path(docker,iid),
                    docker_path(docker, context)], check=True)
    return iid.read_text().strip()


def extract_engine(docker, image):
    command = [*docker, "run", "--rm", "--pull", "never", "--platform", "linux/amd64", "--network", "none",
               "--read-only", "--user", "65534:65534", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]
    return command + ["--entrypoint", "/bin/tar", image, "--format=gnu", "--sort=name", "--mtime=@0",
                      "--owner=0", "--group=0", "--numeric-owner", "-C", "/opt/elysium", "-cf", "-", "firefox"]


def compile_worker(docker, project, source, manifest, temporary, destination):
    check_source(source, manifest)
    entry = project / "platform/openwrt/tools/chat_browser_worker.rs"
    entry_bytes = entry.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(entry_bytes).hexdigest() != manifest["workerEntrySha256"]:
        raise ValueError("Native browser worker entry does not match its component manifest")
    staged = temporary / "source"
    staged.mkdir()
    for filename in ("Cargo.toml", "Cargo.lock", "src-tauri/Cargo.toml"):
        target = staged / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / filename, target)
    shutil.copytree(source / "crates", staged / "crates")
    refs = Path("assets/characters/elysia")
    (staged / refs).mkdir(parents=True)
    for path in (source / refs).glob("*-three-view.png"):
        shutil.copyfile(path, staged / refs / path.name)
    # The lockfile's workspace lists the desktop app. Only its manifest and targets are needed.
    desktop = staged / "src-tauri/src"
    desktop.mkdir()
    (desktop / "main.rs").write_bytes(b"fn main() {}\n")
    (desktop / "lib.rs").touch()
    app = staged / "crates/chat-core/src/bin/elysium-browser-worker.rs"
    app.parent.mkdir(exist_ok=True)
    app.write_bytes(entry_bytes)
    cached = has_image(docker, manifest["workerBuildCache"])
    image = manifest["workerBuildCache"] if cached else manifest["workerToolchain"]
    command = [*docker, "run", "--rm", "--pull", "never" if cached else "missing", "--platform", "linux/amd64",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--workdir", "/workspace",
               "--mount", "type=bind,src=" + docker_path(docker, staged) + ",dst=/input,readonly"]
    script = ["set -eu", "cp -R /input/. /workspace/"]
    if cached:
        command.extend(["--network", "none"])
    else:
        script.append("cargo fetch --locked --target x86_64-unknown-linux-gnu >&2")
    script.extend(["cargo build --offline --locked --release -p elysium-chat-core --bin elysium-browser-worker --features tokio/signal >&2",
                   "cat target/release/elysium-browser-worker"])
    with destination.open("xb") as stream:
        subprocess.run([*command, "--entrypoint", "/bin/sh", image, "-c", "; ".join(script)], stdout=stream, check=True)


def browser_components(project, prepare=False):
    manifest = json.loads((project/FILES/"chat-browser-component.json").read_bytes())
    output = project/ARTIFACTS
    source = Path(os.environ.get("ELYSIUM_CHAT_LEGACY_SOURCE", project.parent/"Elysium-chat")).resolve()
    docker = None
    paths, records = [], []
    for name in ("engine", "worker"):
        path = output / manifest[name+"File"]
        if path.name != manifest[name+"File"]:
            raise ValueError("Invalid browser component filename")
        if prepare and not path.exists():
            output.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=output) as workspace:
                temporary = Path(workspace)
                candidate = temporary / path.name
                supplied = os.environ.get("ELYSIUM_CHAT_BROWSER_COMPONENTS")
                if supplied:
                    shutil.copyfile(Path(supplied) / path.name, candidate)
                else:
                    if docker is None:
                        docker = docker_command()
                    if name == "worker":
                        compile_worker(docker, project, source, manifest, temporary, candidate)
                    else:
                        image = engine_image(docker, project, source, manifest, temporary)
                        with candidate.open("xb") as stream:
                            subprocess.run(extract_engine(docker, image), stdout=stream, check=True)
                verified(project, name, candidate, manifest)
                os.replace(candidate, path)
        records.append(verified(project, name, path, manifest))
        paths.append(path)
    return paths, records


def stage_browser_seeds(project, output):
    paths, records = browser_components(project)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as workspace:
        staged = []
        for kind, path, expected in zip(("engine", "worker"), paths, records):
            target = Path(workspace) / f"browser-{kind}.gz"
            digest, size = hashlib.sha256(), 0
            with path.open("rb") as source, target.open("xb") as raw:
                with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as packed:
                    for chunk in iter(lambda: source.read(1024*1024), b""):
                        size += len(chunk)
                        if size > expected["bytes"]:
                            raise ValueError(f"Browser {kind} changed during staging")
                        digest.update(chunk)
                        packed.write(chunk)
            if size != expected["bytes"] or digest.hexdigest() != expected["sha256"]:
                raise ValueError(f"Browser {kind} changed during staging")
            staged.append(target)
        for target in staged:
            os.replace(target, output / target.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Only verify the existing components")
    parser.add_argument("--stage-seeds", type=Path, help="Stage verified local browser inputs for the native package")
    parser.add_argument("--restore-engine-times", nargs=2, metavar=("OMNI", "MANIFEST"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.restore_engine_times:
        omni, metadata = map(Path, args.restore_engine_times)
        restore_engine_times(omni, json.loads(metadata.read_bytes())["engineOmniZipTimes"])
    elif args.stage_seeds:
        stage_browser_seeds(PROJECT, args.stage_seeds)
    else:
        print(json.dumps(browser_components(PROJECT, prepare=not args.check)[1], indent=2))
