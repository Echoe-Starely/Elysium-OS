#!/bin/sh
set -eu
. ./platform/openwrt/package/elysiumd/files/elysiumd.init
scratch=$(mktemp -d)
trap 'rm -f "$scratch/probe" "$scratch/count"; rmdir "$scratch"' EXIT
cat > "$scratch/probe" <<'EOF'
#!/bin/sh
[ "$1" = --console-listen-address ] || exit 2
n=$(cat "$COUNTER")
echo $((n+1)) > "$COUNTER"
[ "$n" -ge "$READY_AFTER" ] || exit 1
echo '192.168.9.1:80'
EOF
chmod 700 "$scratch/probe"
PROG=$scratch/probe
export COUNTER=$scratch/count READY_AFTER
sleep() { :; }
logger() { :; }
for READY_AFTER in 0 3 15; do
    echo 0 > "$COUNTER"
    [ "$(console_listen_address)" = '192.168.9.1:80' ]
    [ "$(cat "$COUNTER")" -eq $((READY_AFTER+1)) ]
done
echo 0 > "$COUNTER"
READY_AFTER=16
if console_listen_address; then exit 1; fi
[ "$(cat "$COUNTER")" -eq 16 ]
echo 'PASS immediate, deferred, final retry, unavailable LAN'
