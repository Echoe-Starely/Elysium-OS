"""Package the same tty1 files used by the firmware for an existing x86-64 installation."""
import argparse
import gzip
import io
from pathlib import Path
import tarfile


def build(destination, vt_helper):
    files = Path(__file__).resolve().parents[1] / "package/elysiumd/files"
    terminal = "usr/share/elysium/terminal/"
    payload = {}
    with tarfile.open(files / "fbterm-runtime-x86_64.tar.gz", "r:gz") as runtime:
        for member in runtime:
            if member.isfile():
                payload[member.name] = (runtime.extractfile(member).read(), member.mode)
    for source in sorted((files / "antialias").rglob("*")):
        if source.is_file():
            payload[terminal + source.relative_to(files).as_posix()] = (source.read_bytes(), 0o644)
    for name in ("wide.ansi", "compact.ansi", "wide.txt", "compact.txt"):
        payload[terminal + "banner-" + name] = ((files / ("elysium-banner-" + name)).read_bytes(), 0o644)
    for name, source, mode in [
        ("usr/sbin/elysium-console", files / "elysium-console", 0o755),
        ("usr/sbin/elysium-console-screen", files / "elysium-console-screen", 0o755),
        ("usr/sbin/elysium-console-font", vt_helper, 0o755),
        (terminal + "text.sh", files / "elysium-console-text.sh", 0o644),
        (terminal + "glyphs.hex", files / "elysium-console-glyphs.hex", 0o644),
        (terminal + "glyphs.OFL.txt", files / "elysium-console-glyphs.OFL.txt", 0o644),
        ("usr/libexec/elysium-terminal/session", files / "elysium-fbterm-session", 0o755),
        ("etc/profile.d/90-elysium-tty1.sh", files / "elysium-tty1-profile.sh", 0o644),
    ]:
        payload[name] = (source.read_bytes(), mode)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("wb") as output, gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
            for path, (data, mode) in payload.items():
                entry = tarfile.TarInfo(path)
                entry.size = len(data)
                entry.mode = mode
                archive.addfile(entry, io.BytesIO(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--vt-helper", type=Path, required=True, help="SDK-built elysium-console-font executable")
    args = parser.parse_args()
    build(args.destination, args.vt_helper)
