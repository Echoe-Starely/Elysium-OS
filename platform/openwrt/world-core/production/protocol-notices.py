"""Emit the locked Linux REALITY/Vision libraries' redistribution notices."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


SOURCE = "https://github.com/aimalygin/xray-rust"
REVISION = "111e823f06399a72628cd4ba8680ec05d5ff7c4f"
DIRECT = {"xray-proxy", "xray-transport", "xray-routing"}
LICENSE_NAME = re.compile(r"^(?:LICEN[CS]E|COPYING|NOTICE|COPYRIGHT)(?:$|[-_.])", re.I)


def main(project, destination):
    meta = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--offline", "--format-version", "1",
        "--filter-platform", "x86_64-unknown-linux-musl", "--manifest-path",
        str(project / "crates/world-core/Cargo.toml"),
    ]))
    packages = {p["id"]: p for p in meta["packages"]}
    graph = {n["id"]: n["deps"] for n in meta["resolve"]["nodes"]}
    pending = [p["id"] for p in packages.values() if p["name"] in DIRECT]
    included = set()
    while pending:
        key = pending.pop()
        if key in included:
            continue
        included.add(key)
        pending.extend(dep["pkg"] for dep in graph[key]
                       if any(k["kind"] is None for k in dep["dep_kinds"]))

    index, texts = [], {}
    for key in sorted(included, key=lambda k: (packages[k]["name"], packages[k]["version"])):
        pkg = packages[key]
        path = Path(pkg["manifest_path"]).parent
        source = pkg["source"]
        candidates = [f for f in path.iterdir() if f.is_file() and LICENSE_NAME.match(f.name)]
        if pkg.get("license_file"):
            candidates.append(path / pkg["license_file"])
        if source.startswith("git+"):
            assert source.endswith("#" + REVISION)
            root = next(f for f in path.parents if (f / "THIRD_PARTY_NOTICES.md").is_file())
            url = f"{SOURCE}/tree/{REVISION}/{path.relative_to(root).as_posix()}"
            if not candidates:
                candidates.append(root / "LICENSE")
            if pkg["name"] == "xray-utls":
                # Includes copyright, redistribution terms and disclaimer for the Go-derived profiles.
                raw = (root / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
                notice = "## uTLS-derived" + raw.split("## uTLS-derived", 1)[1].split("\n## ", 1)[0]
                refs = [store(texts, notice)]
            else:
                refs = []
        else:
            url = f"https://crates.io/crates/{pkg['name']}/{pkg['version']}"
            refs = []
        for f in sorted(set(candidates)):
            refs.append(store(texts, f.read_text(encoding="utf-8-sig", errors="strict")))
        if not refs:
            # Crates occasionally carry the license in a README or licenses/ directory.
            for f in sorted(path.glob("licenses/*")):
                if f.is_file():
                    refs.append(store(texts, f.read_text(encoding="utf-8-sig")))
        if not refs:
            # These two monorepo subcrates omit their repository's root licenses
            # from the published crate. The corresponding root crates ship them.
            sibling = {"alloc-stdlib":"alloc-no-stdlib", "asn1-rs-impl":"asn1-rs"}[pkg["name"]]
            root = next(p for p in packages.values()
                        if p["name"] == sibling and p["repository"] == pkg["repository"])
            files = sorted(Path(root["manifest_path"]).parent.glob("LICENSE*"))
            assert files
            refs.extend(store(texts, f.read_text(encoding="utf-8-sig")) for f in files)
        attribution = ", ".join(sorted(set(refs)))
        index.append(f"{pkg['name']} {pkg['version']} | {pkg['license'] or 'see source license'}\n"
                     f"{url}\nLicense texts: {attribution}")

    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8", newline="\n") as out:
        out.write(f"World VLESS / REALITY / Vision protocol dependencies\n\n"
                  f"The Rust protocol libraries are from {SOURCE}/tree/{REVISION}.\n"
                  "World links these unmodified libraries into its native executable.\n"
                  "The source distribution for each locked library is identified below. "
                  "Shared license texts appear once.\n\n")
        out.write("\n\n".join(index))
        for key in sorted(texts):
            out.write(f"\n\n----- {key} -----\n{texts[key]}\n")


def store(texts, body):
    body = body.replace("\r\n", "\n").strip()
    key = hashlib.sha256(body.encode()).hexdigest()[:16]
    if key in texts:
        assert texts[key] == body
    texts[key] = body
    return key


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    main(args.project.resolve(), args.out.resolve())
