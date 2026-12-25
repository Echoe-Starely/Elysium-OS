#!/bin/sh

# stage2 resets these variables before including /lib/upgrade/*.sh. Sort this
# hook after platform.sh, which assigns its own RAMFS_COPY_BIN on x86.
# The private worker/runtime under /tmp survives the standard tmp mount move.
RAMFS_COPY_BIN="$RAMFS_COPY_BIN /sbin/ip /usr/bin/sha256sum"
RAMFS_COPY_DATA="$RAMFS_COPY_DATA /usr/libexec/elysium-ram-layout-handoff"
