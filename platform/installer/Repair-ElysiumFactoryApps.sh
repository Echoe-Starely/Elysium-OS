#!/bin/sh
# Offline one-time recovery for empty r1287/r1288 factory application slots.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || exit 1
case "$(jsonfilter -i /etc/elysium/image.json -e '@.package.version')" in
    0.1.0-r1287|0.1.0-r1288) ;;
    *) echo 'Requires r1287 or r1288.' >&2; exit 1 ;;
esac
[ ! -f /etc/elysium/update/prepared.json ] || {
    echo 'Cancel the pending update first.' >&2
    exit 1
}
[ ! -L /var/run/elysium-chat-state ]
mkdir -p -m 0700 /var/run/elysium-chat-state
chmod 700 ./elysiumd
/etc/init.d/elysiumd stop
trap '/etc/init.d/elysiumd start' EXIT
if [ ! -s /usr/lib/elysium-chat/chat_bili_fish.py ]; then
    /etc/init.d/elysium-bili-service stop || true
    /etc/init.d/elysium-chat stop || true
fi
if [ ! -s /usr/lib/elysium/world/world-core ]; then
    /etc/init.d/elysium-world stop || true
fi
sleep 2
./elysiumd --repair-factory-apps
sync
echo REPAIR_OK
