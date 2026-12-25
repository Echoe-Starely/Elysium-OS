#!/bin/sh
# Build the ipv6only variant with the same musl/ubus libraries as r1226.
set -eu
test "$#" -eq 2 || { echo "usage: build.sh OPENWRT_25.12.5_X86_64_SDK OUTPUT_FILE" >&2; exit 2; }
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
sdk=$(CDPATH= cd -- "$1" && pwd)
output=$(realpath -m -- "$2")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$src"
echo "588c753310616069c92998037226b7e613b6662569f53d23d5a7a472ab5ee33b  odhcpd-5d7be43f.tar.gz" | sha256sum -c -
tar -C "$work" -xzf odhcpd-5d7be43f.tar.gz
cd "$work/odhcpd"
patch -s -p1 < "$src/010-local-dns.patch"
export STAGING_DIR="$sdk/staging_dir/target-x86_64_musl"
tool="$sdk/staging_dir/toolchain-x86_64_gcc-14.3.0_musl/bin/x86_64-openwrt-linux-musl"
inc="$STAGING_DIR/usr/include"
lib="$STAGING_DIR/usr/lib"
"$tool-gcc" -std=gnu11 -Os -pipe -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
    -Wformat -Werror=format-security -Werror=implicit-function-declaration \
    -D_GNU_SOURCE -DWITH_UBUS -I"$inc" -I"$inc/libnl-tiny" -I"$inc/json-c" \
    src/odhcpd.c src/config.c src/dhcpv6.c src/dhcpv6-ia.c src/dhcpv6-pxe.c src/ndp.c \
    src/netlink.c src/router.c src/statefiles.c src/ubus.c \
    -Wl,-z,now,-z,relro,-rpath-link,"$lib" -L"$lib" -luci -lubox -lnl-tiny -ljson-c -lubus -o odhcpd
"$tool-strip" odhcpd
install -m 0755 odhcpd "$output"
sha256sum "$output"
