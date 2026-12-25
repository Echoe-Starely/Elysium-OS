# Elysium framebuffer terminal

This directory builds FbTerm 1.7 for OpenWrt 25.12.5 x86-64 using the release SDK and ImageBuilder. The renderer uses FreeType and Fontconfig to draw glyphs into the Linux framebuffer. The SDK's musl, the firmware's zlib and libgcc provide the base ABI.

## Rebuild

On Linux, extract the OpenWrt 25.12.5 x86-64 SDK and ImageBuilder. Install Python 3, GNU make, tar, patch and binutils on the build host. Populate `downloads/` with the inputs listed below. Run the following from this directory with the two environment variables pointing to the extracted SDK and ImageBuilder.

```sh
python3 build.py --sdk "$OPENWRT_SDK" --builder "$OPENWRT_IMAGEBUILDER" \
    --downloads downloads --output fbterm-runtime.tar
gzip -n -9 -c fbterm-runtime.tar > ../../package/elysiumd/files/fbterm-runtime-x86_64.tar.gz
```

The recipe checks input SHA-256 digests and verifies the repository index with the release public key. It rebuilds the identity of each APK and matches it against that index before extracting target libraries. OpenWrt strips section headers from released shared objects. The recipe generates link-only interfaces from their actual function exports, then packages the original release libraries under their SONAMEs. The SDK's strip and sstrip tools process the FbTerm executable in the same order as the firmware package.

## Source inputs

| Inputs | Source |
| --- | --- |
| `fbterm_1.7.orig.tar.gz` and `fbterm_1.7-5.debian.tar.xz` | [Debian FbTerm source pool](https://deb.debian.org/debian/pool/main/f/fbterm/) |
| `fontconfig-2.15.0.tar.xz`, `freetype-2.13.3.tar.xz`, `expat-2.8.4.tar.gz` and `libpng-1.6.50.tar.xz` | [OpenWrt source mirror](https://sources.openwrt.org/) |
| `packages.adb` and the four x86-64 APKs pinned in `build.py` | [OpenWrt 25.12.5 x86-64 packages](https://downloads.openwrt.org/releases/25.12.5/packages/x86_64/packages/) |
| SDK, ImageBuilder, toolchain manifests and checksums | [OpenWrt 25.12.5 x86-64 build artifacts](https://downloads.openwrt.org/releases/25.12.5/targets/x86/64/) |
| Build recipes and release patches for the four private libraries | [OpenWrt packages at the Expat 2.8.4 update](https://github.com/openwrt/packages/tree/3fd8ff8bcc053f3ff2c5b351531e34364a8b58b7) |
| GCC 14.3 runtime library | [GCC source release](https://gcc.gnu.org/pub/gcc/releases/gcc-14.3.0/) |

The recipe applies Debian's GCC 6 compatibility patch from its original source tarball. The local patches use public musl system interfaces, implement bright SGR foreground and background colors, and remove upstream `TIOCCONS` redirection. All terminal windows execute the command that the launcher passes after `--`.

## Runtime

The archive installs `/usr/libexec/elysium-terminal/fbterm`, the private libraries in its sibling `lib/` directory and the notices under `/usr/share/elysium/terminal/antialias/licenses/`. The login launcher supplies a private fontconfig configuration, font families, cache, and library path. The package installs the two terminal fonts separately.
