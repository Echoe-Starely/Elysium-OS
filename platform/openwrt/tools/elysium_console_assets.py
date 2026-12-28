"""Install the Vite console in an offline root without touching independent apps."""
import gzip
import hashlib
import json
from pathlib import Path
import re
import stat


LIMIT = 4 * 1024 * 1024  # elysiumd console_http::MAX_ASSET
MANIFEST = "console-manifest.json"
OUTPUTS = {
    "index.html": ("index", "js"),
    "style.css": ("index", "css"),
    "src/deferred.ts": ("console-pages", "js"),
    "src/assets/elysium-logo-translucent.svg": ("elysium-logo-translucent", "svg"),
    "src/assets/login-nebula.jpg": ("login-nebula", "jpg"),
}


def matches(name, prefix, ext):
    return re.fullmatch(rf"assets/{prefix}-[A-Za-z0-9_-]{{8}}\.{ext}", name)


def read(path):
    info = path.lstat()
    if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= LIMIT):
        raise ValueError(f"unsupported console file: {path}")
    return path.read_bytes()


def build_files(dist):
    if dist.is_symlink() or (dist / "assets").is_symlink():
        raise ValueError("console build directories must not be symlinks")
    manifest = json.loads(read(dist / MANIFEST))
    # Keep the build contract in sync with the HTTP cache allowlist. A new
    # chunk or asset type must not silently disappear from signed updates.
    if set(manifest) != set(OUTPUTS) or manifest["index.html"].get("dynamicImports") != ["src/deferred.ts"]:
        raise ValueError("unexpected console build graph")
    files = {"index.html": read(dist / "index.html"), "yaml-LICENSE.txt": read(dist / "yaml-LICENSE.txt")}
    for key, (prefix, ext) in OUTPUTS.items():
        name = manifest[key]["file"]
        if not matches(name, prefix, ext):
            raise ValueError(f"unexpected console path: {name}")
        files[name] = read(dist / name)
    built = {p.relative_to(dist).as_posix() for p in dist.rglob("*") if p.is_symlink() or not p.is_dir()}
    if built != set(files) | {MANIFEST}:
        raise ValueError("unexpected files in console build")

    main = manifest["index.html"]["file"]
    pages = manifest["src/deferred.ts"]["file"]
    for key, (_, ext) in OUTPUTS.items():
        name = manifest[key]["file"]
        if key == "index.html" or ext in ("css", "svg"):
            if f'"./{name}"'.encode() not in files["index.html"]:
                raise ValueError(f"console HTML does not reference {name}")
        if ext == "css":
            continue
        importer = pages if name == main else main
        if Path(name).name.encode() not in files[importer]:
            raise ValueError(f"{importer} does not reference {name}")
    for name, data in list(files.items()):
        if name.endswith((".js", ".css", ".svg")):
            packed = gzip.compress(data, compresslevel=9, mtime=0)
            if len(packed) > LIMIT:
                raise ValueError(f"compressed console file too large: {name}")
            files[name + ".gz"] = packed
    return files


def verify_image_console(receipt, read_asset):
    """Check the files in the ext4 image against ImageBuilder's overlay receipt."""
    names = {"index.html", "yaml-LICENSE.txt"}
    for prefix, ext in OUTPUTS.values():
        candidates = [name for name in receipt if matches(name, prefix, ext)]
        if len(candidates) != 1:
            raise ValueError(f"missing or ambiguous console asset: {prefix}.{ext}")
        name = candidates[0]
        names.add(name)
        if ext in ("js", "css", "svg"):
            names.add(name + ".gz")
    for name in sorted(names):
        data = read_asset(name)
        if not data or hashlib.sha256(data).hexdigest() != receipt.get(name):
            raise ValueError(f"console asset differs from image receipt: {name}")


def previous_assets(web):
    """Keep one generation for clients that received HTML just before reboot."""
    index = web / "index.html"
    if not index.exists():
        return set()
    html = read(index)
    entries = set(re.findall(rb'(?:src|href)="\./(assets/index-[\w-]{8}\.(?:js|css))"', html))
    previous = {name.decode("ascii") for name in entries}
    # Only follow references from the installed, signed entry, never from an
    # older retained module. This bounds the grace period to one upgrade.
    for name in tuple(previous):
        if name.endswith(".js") and (web / name).is_file():
            script = read(web / name)
            for path in (web / "assets").iterdir():
                asset = "assets/" + path.name
                if any(matches(asset, *spec) for spec in OUTPUTS.values()) and path.name.encode() in script:
                    previous.add(asset)
    return previous


def install_console(dist: Path, web: Path):
    files = build_files(dist)
    assets = web / "assets"
    for directory in (web, assets):
        if directory.is_symlink():
            raise ValueError(f"unexpected console directory link: {directory}")
        directory.mkdir(mode=0o755, parents=True, exist_ok=True)
        directory.chmod(0o755)
    # Keep originals only. The server can serve identity when the old gzip
    # copy is retired. Never touch independent app bundles or stable names.
    previous = previous_assets(web)
    for path in assets.iterdir():
        name = "assets/" + path.name
        if name not in previous and any(matches(name.removesuffix(".gz"), *spec) for spec in OUTPUTS.values()):
            path.unlink()
    for name, data in files.items():
        path = web / name
        path.unlink(missing_ok=True)
        with path.open("xb") as output:
            output.write(data)
        path.chmod(0o644)
        if read(path) != data:
            raise ValueError(f"console file copy mismatch: {name}")
