"""Cross-build the private FbTerm runtime with the OpenWrt 25.12.5 x86-64 SDK."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile


HERE = Path(__file__).resolve().parent
SOURCES = {
    "fbterm_1.7.orig.tar.gz": "b98d487e84618503887e3996162354c482e24884bad8bf2219b6776372f306ad",
    "fbterm_1.7-5.debian.tar.xz": "a473a1aeda3d62ca3c22fad9396140a7f2fa3672768e47ec590c0f8d24d853ef",
    "fontconfig-2.15.0.tar.xz": "63a0658d0e06e0fa886106452b58ef04f21f58202ea02a94c39de0d3335d7c0e",
    "freetype-2.13.3.tar.xz": "0550350666d427c74daeb85d5ac7bb353acba5f76956395995311a9c6f063289",
    "fontconfig-2.15.0-r1.apk": "46bd27782cde98cdc00f80d96a2d5a681e5f18c046fee2ee9c102d3de4accd59",
    "libfreetype-2.13.3-r1.apk": "10a230bc3ad03f8274f30b743877759b1df3245445a0433544e04ff4c3db800b",
    "libexpat-2.8.4-r1.apk": "1f752f06f2f9b8aaa2ece9b87275a1a140b299bd0dc3e34e13e4cd2e69df7c94",
    "libpng-1.6.50-r1.apk": "d8c720a924d3c936780d21ede91c0f93a0713f6a926ed1162dbd397023cf650d",
}


def verify_release_packages(apk, keys, downloads, work):
    index = downloads / "packages.adb"
    release_key = work / "release-key"
    release_key.mkdir()
    shutil.copyfile(keys / "openwrt-25.12.pem", release_key / "openwrt-25.12.pem")
    subprocess.run([apk, "--keys-dir", release_key, "verify", index], check=True)
    local = work / "packages.adb"
    apks = [downloads / name for name in SOURCES if name.endswith(".apk")]
    subprocess.run([apk, "--allow-untrusted", "mkndx", "-o", local, *apks], check=True)

    def entries(path):
        dump = subprocess.check_output([apk, "adbdump", path], text=True)
        return set(re.findall(r"^  - name: ([^\n]+)\n    version: ([^\n]+)\n    hashes: ([0-9a-f]+)$",
                              dump, re.MULTILINE))

    local_entries = entries(local)
    if len(local_entries) != len(apks) or not local_entries.issubset(entries(index)):
        raise ValueError("APK contents do not match the signed OpenWrt package index")


def build(sdk, builder, downloads, output, work):
    toolchain, = (sdk / "staging_dir").glob("toolchain-x86_64*")
    target = "x86_64-openwrt-linux-musl"
    prefix = str(toolchain / "bin" / target) + "-"
    root = work / "apk"
    root.mkdir()
    apk = builder / "staging_dir/host/bin/apk"
    verify_release_packages(apk, builder / "keys", downloads, work)
    for name, expected in SOURCES.items():
        path = downloads / name
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"Input checksum mismatch: {name}")
        if name.endswith(".apk"):
            # OpenWrt signs the repository index. The exact APK bytes are pinned above.
            subprocess.run([apk, "--allow-untrusted", "extract", "--no-chown",
                            "--destination", root, path], check=True)
        else:
            subprocess.run(["tar", "-xf", path, "-C", work], check=True)
    source = work / "fbterm-1.7"
    for patch in [work / "debian/patches/0001-Fix-build-with-gcc-6.patch", *sorted(HERE.glob("*.patch"))]:
        subprocess.run(["patch", "-p1", "--input", patch], cwd=source, check=True)

    lib = root / "usr/lib"
    # OpenWrt's sstrip removes section headers. GNU ld cannot link against those
    # files. Link to the exact functions exported by the release, then ship the
    # original musl libraries unchanged. The link-only files never enter the tar.
    link = work / "link"
    link.mkdir()
    for name in ["libfontconfig.so.1", "libfreetype.so.6"]:
        symbols = subprocess.check_output(["readelf", "-sWD", lib / name], text=True)
        funcs = re.findall(r"^\s*\d+:\s+\w+\s+\d+ FUNC\s+(?:WEAK|GLOBAL)\s+DEFAULT\s+\d+ (\w+)$",
                           symbols, flags=re.MULTILINE)
        if not funcs:
            raise ValueError(f"No exported functions in {name}")
        text = "".join(f".global {s}\n.type {s}, @function\n{s}:\n" for s in sorted(set(funcs)))
        text += 'ret\n.section .note.GNU-stack,"",@progbits\n'
        subprocess.run([prefix + "gcc", "-x", "assembler", "-shared", "-nostdlib", "-",
                        "-Wl,-soname," + name, "-o", link / name.rsplit(".", 1)[0]],
                       input=text, text=True, check=True, env={**os.environ, "STAGING_DIR": str(sdk / "staging_dir")})
    env = {**os.environ, "PATH": f"{toolchain}/bin:/usr/local/bin:/usr/bin:/bin",
           "STAGING_DIR": str(sdk / "staging_dir"), "CC": prefix + "gcc", "CXX": prefix + "g++",
           "CXXFLAGS": "-Os -std=gnu++98 -ffile-prefix-map=" + str(work) + "=.",
           "LDFLAGS": f"-L{link} -static-libstdc++ -shared-libgcc",
           "FT2_CFLAGS": f"-I{work}/freetype-2.13.3/include", "FT2_LIBS": "-lfreetype",
           "FC_CFLAGS": f"-I{work}/fontconfig-2.15.0", "FC_LIBS": "-lfontconfig",
           "SOURCE_DATE_EPOCH": "1782737960"}
    subprocess.run(["sh", "configure", f"--host={target}", "--disable-vesa", "--disable-gpm",
                    "--enable-epoll", "--enable-signalfd"], env=env, cwd=source, check=True)
    subprocess.run(["make", "-C", "src", "-j4"], cwd=source, env=env, check=True)
    stage = work / "root"
    runtime = stage / "usr/libexec/elysium-terminal"
    (runtime / "lib").mkdir(parents=True)
    subprocess.run([prefix + "strip", "-o", runtime / "fbterm", source / "src/fbterm"], env=env, check=True)
    subprocess.run([sdk / "staging_dir/host/bin/sstrip", "-z", runtime / "fbterm"], check=True)
    for name in ["libfontconfig.so.1", "libfreetype.so.6", "libexpat.so.1", "libpng16.so.16"]:
        shutil.copyfile(lib / name, runtime / "lib" / name)
    licenses = stage / "usr/share/elysium/terminal/antialias/licenses"
    licenses.mkdir(parents=True)
    shutil.copyfile(source / "COPYING", licenses / "FbTerm-GPL-2.0.txt")
    shutil.copyfile(source / "AUTHORS", licenses / "FbTerm-Authors.txt")
    shutil.copyfile(work / "debian/copyright", licenses / "FbTerm-Debian.txt")
    shutil.copyfile(work / "fontconfig-2.15.0/COPYING", licenses / "Fontconfig.txt")
    shutil.copyfile(work / "freetype-2.13.3/docs/FTL.TXT", licenses / "FreeType.txt")
    shutil.copyfile(work / "freetype-2.13.3/LICENSE.TXT", licenses / "FreeType-Licenses.txt")
    for driver in ("bdf", "pcf"):
        shutil.copyfile(work / f"freetype-2.13.3/src/{driver}/README", licenses / f"FreeType-{driver}.txt")
    for name in ("Expat.txt", "libpng.txt", "GCC-Runtime.txt", "GCC-GPLv3.txt"):
        shutil.copyfile(HERE / name, licenses / name)
    with tarfile.open(output, "w") as archive:
        for path in sorted(stage.rglob("*")):
            if path.is_dir():
                continue
            info = archive.gettarinfo(str(path), str(path.relative_to(stage)))
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mtime = int(env["SOURCE_DATE_EPOCH"])
            info.mode = 0o755 if path == runtime / "fbterm" else 0o644
            with path.open("rb") as stream:
                archive.addfile(info, stream)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("sdk", "builder", "downloads", "output"):
        parser.add_argument("--" + argument, required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="elysium-fbterm-build-") as tmp:
        build(args.sdk.resolve(), args.builder.resolve(), args.downloads.resolve(),
              args.output.resolve(), Path(tmp))
