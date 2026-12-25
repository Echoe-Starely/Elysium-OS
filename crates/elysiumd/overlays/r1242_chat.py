"""Stage the frozen native r1242 host and the cleaned Chat gateway in a fresh workspace."""
import argparse
import hashlib
from pathlib import Path
import shutil
import tempfile


SOURCE = Path(__file__).resolve().parents[1] / "src"
HOST_SRC = Path("crates/elysiumd/src")
BASE = {
    "Cargo.toml": "81f515dc30dc6028c1cb554c998de514c7adcec2979512d498454d49b395b348",
    "Cargo.lock": "bdb3d35dc3fa371eb06c650f472f9061af46afbe93262b73cee94336736cfaaa",
    "crates/elysiumd/Cargo.toml": "d8f931c0c1229ac0c43a392c622f8f210492017032060a92462452a74179b39c",
    "crates/elysiumd/src/server.rs": "610986467d6e517ee7bf8b75b7dae18243528097d6aa21342eb57170ebd0ae1f",
}
# Sorted relative POSIX path, NUL, and raw SHA-256 for every regular file.
# This also pins World, the daemon binary entry point, vendor code, and compile-time fixtures.
HOST_TREE = "f94d522e1d1a8e0de275dc00c3ea83bb90cea49cb4a2ccabeabfd096b4d1a7ac"
OVERLAY = {
    "chat_defaults.json", "chat_http.rs", "chat_http_tests.rs", "chat_media_http.rs",
    "chat_model_catalog.rs", "chat_platform_http.rs", "chat_reply_restore.rs",
    "chat_runtime.rs", "chat_settings.rs", "chat_social_http.rs",
}
RETIRED = {"chat_fish_http.rs", "chat_website.rs", "chat_x_fish_http.rs"}


def tree_digest(root):
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*"), key=lambda entry: entry.relative_to(root).as_posix()):
        if path.is_symlink():
            raise ValueError(f"Unexpected symbolic link in native host source: {path}")
        if path.is_file():
            digest.update(path.relative_to(root).as_posix().encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
        elif not path.is_dir():
            raise ValueError(f"Unexpected non-source entry: {path}")
    return digest.hexdigest()


def stage(baseline, output):
    baseline, output = baseline.resolve(), output.resolve()
    if output.exists() or output.is_relative_to(baseline) or baseline.is_relative_to(output):
        raise ValueError("Choose a fresh output directory outside the frozen host.")
    for filename, expected in BASE.items():
        if hashlib.sha256((baseline / filename).read_bytes()).hexdigest() != expected:
            raise ValueError("Unexpected r1242 host input: " + filename)
    for filename in OVERLAY:
        path = SOURCE / filename
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Missing local gateway source: {filename}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as temporary:
        work = Path(temporary) / "host"
        shutil.copytree(baseline, work, symlinks=True)
        if tree_digest(work) != HOST_TREE:
            raise ValueError("The native host differs from the pinned r1242 build tree.")
        for filename in RETIRED:
            (work / HOST_SRC / filename).unlink()
        for filename in OVERLAY:
            shutil.copy2(SOURCE / filename, work / HOST_SRC / filename)
        if output.exists():
            raise FileExistsError(output)
        work.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    stage(args.baseline, args.output)
