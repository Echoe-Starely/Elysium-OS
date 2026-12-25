"""Recreate the two release workspaces used with the r1225 source overlays."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil

HERE = Path(__file__).resolve().parent
BASE = {
    "daemon": "79299e82837ff46f627fd0fdb9644da7b0ae393165fcc96e5cf3ae38512d77f7",
    "renderer": "1332a6f71877384ecf0753a2e8a096c99707200ba4a9ae24481e3ed09e649a24",
}
COMBINED = {
    "daemon": "0adc40397b586e5927c46d41bdacb7f29b8e1d4c26b5e1c9905de824bce99867",
    "renderer": "4917d0fffd44aace6f91673d40047d8244392286f7a4670dc2087b377c2a6a92",
}


def files_under(root, entries):
    files = {}
    for path in entries:
        if path.is_symlink():
            raise ValueError("unexpected symlink in frozen sources")
        if path.is_dir():
            files.update(files_under(root, path.iterdir()))
        elif path.is_file():
            files[path.relative_to(root).as_posix()] = path
        else:
            raise ValueError(f"missing or irregular source file: {path}")
    return files


def check(files, expected, stage):
    contents = {name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in files.items()}
    encoded = json.dumps(contents, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    if hashlib.sha256(encoded).hexdigest() != expected:
        raise ValueError(f"{stage} differs from the release source inventory")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon-base", type=Path, required=True)
    parser.add_argument("--renderer-base", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    roots = {"daemon": args.daemon_base, "renderer": args.renderer_base}
    inputs = {}
    for name, base in roots.items():
        if name == "renderer":
            entries = [base / item for item in ("Cargo.toml", "Cargo.lock", "src")]
            overlay = HERE / "renderer/crates/elysium-world"
        else:
            entries = [base / item for item in ("Cargo.toml", "Cargo.lock", ".cargo", "crates", "platform", "vendor")]
            overlay = HERE / "daemon"
        files = files_under(base, entries)
        check(files, BASE[name], f"{name} base")
        files.update(files_under(overlay, overlay.iterdir()))
        check(files, COMBINED[name], f"{name} candidate")
        inputs[name] = files
    args.out.mkdir()
    for role, files in inputs.items():
        for name, source in files.items():
            target = args.out / role / name
            target.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(source, target)
        destination = args.out / role
        check(files_under(destination, destination.iterdir()), COMBINED[role], role)
        print(f"{role} {len(files)} files {COMBINED[role]}")


if __name__ == "__main__":
    main()
