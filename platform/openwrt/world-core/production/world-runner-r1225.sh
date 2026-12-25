#!/bin/sh
set -eu
umask 077
. /usr/share/elysium/world/network.sh
core=/usr/lib/elysium/world/world-core
prepare=/usr/sbin/elysium-world-native
control=/tmp/elysium-world-control
private_world_dir "$control"
if [ "${1:-}" = --test ] || [ "${1:-}" = --candidate ]; then
    [ "$#" = 3 ] || exit 2
    if [ "$1" = --candidate ]; then world_check_offload; fi
    temp=$(mktemp -d "$control/check.XXXXXX")
    trap 'rm -rf "$temp"' EXIT
    command=prepare-check
    [ "$1" != --candidate ] || command=prepare-candidate
    "$prepare" "$command" "$2" "$3" "$temp"
    "$core" check "$temp/boot.json"
    [ "$1" != --candidate ] || "$prepare" commit-seeds "$2" "$temp"
    exit 0
fi
[ "$#" = 0 ] || exit 2
# Arm the forward and DNS guard before any operation that may fail or block.
world_network guard
rm -f "$control/ready"
receipt=$(/usr/sbin/elysiumd --world-runtime-configuration)
status=$(printf '%s' "$receipt" | jsonfilter -e '@.status')
case "$status" in
    DISABLED) world_network stop; exit 0;;
    READY) ;;
    *) exit 1;;
esac
world_check_offload
directory=$(printf '%s' "$receipt" | jsonfilter -e '@.directory')
config=$(printf '%s' "$receipt" | jsonfilter -e '@.config')
run="$control/run"
private_world_dir "$run"
"$prepare" prepare "$directory" "$config" "$run"
lan=$(world_lan)
ip -j address show dev "$lan" > "$run/addresses.json"
app_data=$(/usr/sbin/elysiumd --application-data-directory elysium.world)
case "$app_data" in /*) ;; *) exit 1;; esac
persistent="$app_data/native-v1"
private_world_dir "$persistent"
BOOT="$run/boot.json" ADDRESSES="$run/addresses.json" PERSISTENT="$persistent" ucode /usr/share/elysium/world/network-settings.uc > "$run/active.new"
mv -f "$run/active.new" "$run/active.json"
"$core" check "$run/active.json"
world_network start
# procd owns the core PID after exec. Readers require a successful control
# request as well as this identity, including during respawn.
printf '%s\n' "$config" > "$control/ready.new"
mv -f "$control/ready.new" "$control/ready"
ELYSIUM_WORLD_LOCAL_DNS_ZONES=$(uci -q get 'dhcp.@dnsmasq[0].local' || :)
ELYSIUM_WORLD_LOCAL_DNS_PORT=$(uci -q get 'dhcp.@dnsmasq[0].port' || echo 53)
export ELYSIUM_WORLD_LOCAL_DNS_ZONES ELYSIUM_WORLD_LOCAL_DNS_PORT
exec "$core" "$run/active.json"
