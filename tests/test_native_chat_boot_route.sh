#!/bin/sh
# Exercise the installed shell logic against real kernel routes. All interfaces
# and routes below belong exclusively to this temporary network namespace.
set -eu
if [ "${1:-}" != --private ]; then
    exec unshare --net /bin/sh "$0" --private
fi
files=$(dirname "$0")/../platform/openwrt/package/elysiumd/files
state=$(mktemp -d /tmp/elysium-boot-route.XXXXXXXX)
trap 'rm -rf -- "$state"' EXIT
# Load the service's functions without launching the privileged QQ supervisor.
sed -n '/^has_uplink_route()/,/^stop()/ { /^stop()/!p; }' "$files/elysium-qq-service" > "$state/route-functions"
. "$state/route-functions"
ip link set lo up
ip link add trial0 type veth peer name trial1
ip link set trial0 up
ip link set trial1 up
if has_uplink_route; then exit 1; fi
ip -4 route add unreachable default
if has_uplink_route; then exit 1; fi
ip -4 route del unreachable default
calls=0
sleep() { calls=$((calls + 1)); }
wait_boot_route
[ "$calls" = 8 ]  # no default at all still releases the automatic start
calls=0
sleep() { calls=$((calls + 1)); ip -4 route add default dev trial0; }
wait_boot_route
[ "$calls" = 1 ]
ip -4 route del default dev trial0
ip -6 route add default dev trial0
calls=0
wait_boot_route
[ "$calls" = 0 ]
ip -6 route del default dev trial0
calls=0
sleep() { calls=$((calls + 1)); touch "$state/stop-request"; }
if wait_boot_route; then exit 1; fi
[ "$calls" = 1 ]
rm "$state/stop-request"
saved_state=$state
extra_command() { :; }
. "$files/elysium-chat.init"
(
    # S96 may create the shared runtime directory as S97 enters mkdir.
    state=$saved_state/concurrent
    mkdir() { command mkdir -m 0700 "$state"; command mkdir "$@"; }
    lock_commands
    test -f "$state/commands.lock"
)
state=$saved_state
running() { return 0; }
start() { echo duplicate-start >&2; exit 1; }
start_qr
[ -f "$state/start-now" ]
calls=0
wait_boot_route
[ "$calls" = 0 ]
procd_open_instance() { :; }
procd_set_param() {
    if [ "$1" = command ]; then [ "$2" = /usr/sbin/elysium-qq-service ] && [ "$3" = "$expected" ]; fi
}
procd_close_instance() { :; }
for expected in boot resume; do start_service "$expected"; done
echo 'Native QQ cold boot, IPv4/IPv6 route, offline deadline, manual start and stop passed.'
