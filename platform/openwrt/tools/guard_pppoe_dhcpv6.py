"""Give the explicit WAN DHCPv6 interface ownership of its PPP IPv6CP link."""
import hashlib
import sys
from pathlib import Path


# OpenWrt 25.12.5 ppp-mod-pppoe image, /lib/netifd/ppp6-up.
UPSTREAM = "6b09ba62b15a59bd27cc021bcdd229459f78440fd59a5ff82c5ef71e98fd9a19"
ANCHOR = b'if [ -n "$AUTOIPV6" ]; then\n'
GUARD = b'''\t# The enabled, explicit wan6 already runs DHCPv6 on this PPP link.
\t# Leave normal IPv6CP notifications and ip-up.d hooks above intact.
\tif [ "$PPP_IPPARAM" = wan ] && ucode -e '
\t\tlet c = require("uci").cursor();
\t\tlet v6 = c.get_all("network", "wan6");
\t\tif (c.get("network", "wan") !== "interface" ||
\t\t    c.get("network", "wan", "proto") !== "pppoe" ||
\t\t    index([null, "auto"], c.get("network", "wan", "ipv6")) < 0 ||
\t\t    v6?.[".type"] !== "interface" || v6.proto !== "dhcpv6" || v6.device !== "@wan" ||
\t\t    index([null, "0", "off", "no", "false"], v6.disabled) < 0 ||
\t\t    index([null, "1", "on", "yes", "true"], v6.auto) < 0)
\t\t\texit(1);
\t\tlet bus = require("ubus").connect();
\t\tlet owner = bus?.call("network.interface.wan6", "status");
\t\tlet wan = bus?.call("network.interface.wan", "status");
\t\tif (wan?.proto !== "pppoe" || owner?.proto !== "dhcpv6" ||
\t\t    owner.dynamic !== false || owner.autostart !== true ||
\t\t    (owner.device && owner.device !== "@wan" && owner.device !== getenv("IFNAME")))
\t\t\texit(1);
\t' 2>/dev/null; then
\t\texit 0
\tfi
'''


def guarded(source):
    if hashlib.sha256(source).hexdigest() != UPSTREAM or source.count(ANCHOR) != 1:
        raise ValueError("Review the installed OpenWrt ppp6-up before building this image")
    return source.replace(ANCHOR, ANCHOR + GUARD, 1)


if __name__ == "__main__":
    path = Path(sys.argv[1])
    path.write_bytes(guarded(path.read_bytes()))
