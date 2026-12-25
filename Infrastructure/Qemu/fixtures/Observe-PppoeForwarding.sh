#!/bin/sh
# Read-only observations for the isolated PPPoE fixture.
set -eu
umask 077
dir=/tmp/elysium-pppoe-forwarding
mkdir "$dir"

# Stop when the test ends, even if its SSH connection disappears.
ip -ts -4 monitor route address >"$dir/rtnetlink.log" 2>"$dir/rtnetlink.error" &
route_pid=$!
trap 'kill "$route_pid" 2>/dev/null || true; wait "$route_pid" 2>/dev/null || true' EXIT
trap 'exit 0' INT TERM HUP
printf 'READY\n'

previous=''
end=$(($( /tmp/elysium-ppp-observer now )+275000000000))
while [ "$(/tmp/elysium-ppp-observer now)" -lt "$end" ]; do
    route=0; zone=0
    if ip -4 route get 198.18.0.10 2>/dev/null | grep -q ' dev pppoe-wan '; then route=1; fi
    if [ "$route" -eq 1 ] && nft list chain inet fw4 accept_to_wan 2>/dev/null | grep -q 'oifname.*"pppoe-wan".*accept'; then zone=1; fi
    current="$route $zone"
    if [ "$current" != "$previous" ]; then
        printf '%s route=%s zone=%s\n' "$(/tmp/elysium-ppp-observer now)" "$route" "$zone"
        previous=$current
    fi
    /tmp/elysium-ppp-observer pause 200
done
