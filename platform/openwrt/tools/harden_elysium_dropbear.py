"""Bind the Elysium-owned Dropbear listener to the actual LAN device."""
import hashlib
import sys
from pathlib import Path


UPSTREAM = "2bed21dcd3c6324c1ebfb75cf3c76952c0d258f33feacc675aec200e64a63ab1"
ANCHOR = b'\tInterface=$(normalize_list "${Interface}")\n'
RULE = (b'\t# Elysium: an unavailable LAN must never become a wildcard listener.\n'
        b'\tif [ "$1" = elysium ] && [ "$Interface" = lan ] && [ -z "$DirectInterface" ]; then\n'
        b'\t\tDirectInterface=lan\n'
        b'\t\tlocal elysium_auth\n'
        b'\t\tconfig_get elysium_auth "$1" ElysiumAuth\n'
        b'\t\tif [ "$elysium_auth" = webPassword ]; then\n'
        b'\t\t\t[ "$PasswordAuth:$RootPasswordAuth" = 0:0 ] || return 1\n'
        b'\t\t\tlocal PROG=/usr/libexec/elysium-ssh/dropbear\n'
        b'\t\t\t[ -x "$PROG" ] || return 1\n'
        b'\t\t\tlocal PasswordAuth=1 RootPasswordAuth=1\n'
        b'\t\tfi\n'
        b'\tfi\n')
PROCESS_CHECK = b'grep -F -q -e "${PROG}" "/proc/${pid}/cmdline"'


def harden(path):
    original = path.read_bytes()
    if (hashlib.sha256(original).hexdigest() != UPSTREAM or original.count(ANCHOR) != 1
            or original.count(PROCESS_CHECK) != 2):
        raise ValueError("Review the installed OpenWrt Dropbear init before building this image")
    modified = original.replace(ANCHOR, ANCHOR + RULE, 1)
    path.write_bytes(modified.replace(PROCESS_CHECK, PROCESS_CHECK.replace(
        b' -e "${PROG}"', b' -e "${PROG}" -e /usr/libexec/elysium-ssh/dropbear')))


if __name__ == "__main__":
    harden(Path(sys.argv[1]))
