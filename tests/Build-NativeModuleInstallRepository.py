"""Bundle the existing frozen dependency inputs for the installed RPCD boot test."""
import argparse
import hashlib
import json
import re
import tarfile
from pathlib import Path


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    project = Path(__file__).resolve().parent.parent
    profiles = project / "platform/openwrt/profiles"
    cache = project / ".tmp/openwrt-dependencies"
    output = args.output.resolve()
    if not output.is_relative_to(project / ".tmp") or output.exists():
        raise ValueError("repository output must be a new file under project .tmp")
    base = read_json(profiles / "multi-uplink-artifacts.json")
    extra = read_json(profiles / "network-access-artifacts.json")
    repo_overrides = {r["id"]: r for r in extra["repositoryOverrides"]}
    package_overrides = {p["name"]: p for p in extra["packageOverrides"]}
    files = {}

    def add(destination, source, spec):
        if destination in files or not source.is_file():
            raise ValueError(f"missing or duplicate repository file: {destination}")
        data = source.read_bytes()
        if hashlib.sha256(data).hexdigest() != spec["sha256"]:
            raise ValueError(f"repository input differs: {destination}")
        files[destination] = source

    ids = {r["id"] for r in base["repositories"]}
    for repo in base["repositories"]:
        name = repo["id"]
        if not re.fullmatch(r"[a-z]+", name):
            raise ValueError("unsafe repository name")
        scope = "network-access" if name in repo_overrides else "multi-uplink"
        index = repo_overrides.get(name, repo)["index"]
        add(f"{name}/packages.adb", cache / scope / "indexes" / index["localFilename"], index)

    def package(spec, directory):
        filename = spec["filename"]
        repo = spec["repository"]
        if repo not in ids or not re.fullmatch(r"[A-Za-z0-9._+~-]+\.apk", filename):
            raise ValueError("unsafe package entry")
        add(f"{repo}/{filename}", cache / directory / filename, spec)

    for spec in base["artifacts"]:
        if spec["name"] in package_overrides:
            package(package_overrides[spec["name"]], "network-access/package-overrides")
        else:
            package(spec, "multi-uplink/packages")
    for spec in extra["artifacts"]:
        package(spec, "network-access/packages")
    with tarfile.open(output, "x") as archive:
        for destination, source in sorted(files.items()):
            archive.add(source, arcname=destination, recursive=False)
    print(json.dumps({"files": len(files), "sha256": hashlib.sha256(output.read_bytes()).hexdigest()}))


if __name__ == "__main__":
    main()
