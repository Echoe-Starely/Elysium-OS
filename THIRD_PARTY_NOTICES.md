# Elysium OS third-party notices

## World VLESS / REALITY / Vision

World links the Rust protocol libraries from xray-rust at commit
`111e823f06399a72628cd4ba8680ec05d5ff7c4f` under MPL-2.0. The locked
libraries, upstream source locations, and license texts shipped with the router
are listed in [the protocol notices](platform/openwrt/world-core/production/licenses/world-protocols.txt).

## Liquid Glass React prototype attribution

The frozen r1224 console source retains an early lens shader adapted from
Liquid Glass React. Published builds from that source contain the shader.
Copyright 2025 Max Rovensky. [Upstream MIT license](https://github.com/rdev/liquid-glass-react/blob/master/LICENSE)

The r1224 source archive is not included in this repository. The current
console uses the material and refraction APIs of Elysium UI System.

## Source dependencies and bundled resources

- [tar-rs](vendor/tar/ELYSIUM_PATCH.md) includes local changes and retains its [MIT](vendor/tar/LICENSE-MIT) and [Apache-2.0](vendor/tar/LICENSE-APACHE) license options.
- [odhcpd](platform/openwrt/odhcpd/README.md) includes upstream sources, a local patch and the [GPLv2 text](platform/openwrt/odhcpd/COPYING).
- The [terminal fonts](platform/openwrt/terminal/fonts/antialias/README.md) and [console glyphs](platform/openwrt/package/elysiumd/files/elysium-console-glyphs.OFL.txt) carry their own SIL Open Font License notices.
- The Chat sandbox profile has a separate [license](platform/openwrt/package/elysiumd/files/chat-seccomp.LICENSE.txt).
- The [SSH](platform/openwrt/ssh/README.md) and [FbTerm](platform/openwrt/terminal/fbterm/README.md) recipes identify the upstream inputs and notices for separately built runtime archives.
