# Elysium OS LAN DNS package

This directory contains the corresponding odhcpd source and Elysium changes for the OpenWrt x86-64 IPv6-only package. The upstream commit is `5d7be43f8b9dec0eb47e245cfab81108bb131273`. Its complete source archive and GPLv2 license are included. The patch, binary build and package build are maintained here. [Upstream source](https://github.com/openwrt/odhcpd/tree/5d7be43f8b9dec0eb47e245cfab81108bb131273)

In automatic server mode each LAN uses its own IPv6 link-local address for RA and DHCPv6. Explicit DNS lists retain priority. Relayed DHCPv6 requests use a routable address, and a client ID is included in the nested reply's advertised length. Each automatic RDNSS advertisement lasts three maximum advertisement intervals. On shutdown, address rotation or change to manual DNS the daemon can withdraw its previously advertised automatic address for the remainder of that lifetime. A successful advertisement records ownership on that interface. A process restart or interface replacement discards the ownership record. An upgraded r1226 client's RA cache can retain an older address until its advertised lifetime expires. A DHCPv6 client receives the current address when it renews. The server cannot enforce how a handset combines DNS learned from both sources.

The automatic link-local choice applies to clients on the LAN's own link, including devices behind a layer-2 access point. A separate downstream router relaying RA across layer 3 needs DNS usable on its own link. RA forwarding by third-party relays is outside the server-mode test.

## Build

Use the OpenWrt 25.12.5 x86-64 SDK with the staged target headers and libraries for libuci, libubox, libubus, libnl-tiny and json-c. The original official APK SHA-256 is `a8a9b87839e67b64543ec102843d88956a841aa27f146d092feb2c615011b8ea`. Both scripts build offline once these inputs are available.

```sh
sh build.sh /path/to/sdk /tmp/odhcpd
python3 build-package.py /path/to/sdk /path/to/official-r1.apk /tmp/odhcpd-ipv6only-2026.06.29~5d7be43f-r1227.apk
```

The package keeps the official package name, dependencies, init script, UCI defaults, update helper and APK lifecycle scripts. Its revision distinguishes this version from the OpenWrt base revision. A future firmware moving to a newer OpenWrt revision must rebase or retire the patch and run the wire tests. The firmware builder embeds and authenticates the package as part of the signed system update.

## Test

Run `tests/world_core_transparent_qemu.py` with the existing offline x86 lab inputs and `--lan-dns-daemon /path/to/candidate-odhcpd`. It boots a guest with no external NIC. Synthetic LANs use actual netifd, ubus, the previous server, the candidate server and odhcp6c. The independent World DNS suite covers UDP and TCP queries and forwarding through the proxy.
