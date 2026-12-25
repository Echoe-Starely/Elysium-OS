#!/bin/sh
# Run the two release scripts in a private overlay of the supplied OpenWrt rootfs.
# No router, QQ process, component download or online account is used.
set -eu
if [ "${1:-}" != --private ]; then
    [ "$(id -u)" = 0 ] && [ "$#" = 1 ] || exit 2
    exec unshare --mount --net --propagation private /bin/sh "$0" --private "$1"
fi
files=$(realpath "$(dirname "$0")/../platform/openwrt/package/elysiumd/files")
base=$(realpath "$2")
lab=$(mktemp -d /tmp/elysium-chat-data.XXXXXXXX)
root="$lab/root"
writer=
cleanup() {
    if [ -n "$writer" ]; then kill "$writer" 2>/dev/null || :; wait "$writer" 2>/dev/null || :; fi
    umount -R "$root" 2>/dev/null || :
    umount "$lab/lower" 2>/dev/null || :
    if ! findmnt -rn -o TARGET | grep -Fq "$lab/"; then rm -rf -- "$lab"; fi
}
trap cleanup EXIT
mkdir "$root" "$lab/lower" "$lab/upper" "$lab/work"
mount -o ro,loop,noload "$base" "$lab/lower"
mount -t overlay overlay -o "lowerdir=$lab/lower,upperdir=$lab/upper,workdir=$lab/work" "$root"
cp "$files/elysium-qq-service" "$root/usr/sbin/elysium-qq-service"
cp "$files/qq-native-install" "$root/usr/lib/elysium-chat/native-install"
cp "$files/elysium-chat.init" "$root/etc/init.d/elysium-chat"
mount -t proc proc "$root/proc"
for dev in null urandom; do touch "$root/dev/$dev"; mount --bind "/dev/$dev" "$root/dev/$dev"; done
target="$root/mnt/elysium-data"
app=applications/elysium.chat
mkdir -p "$root/tmp/run" "$target/$app" "$lab/data/$app"
rm -f "$root/etc/elysium/update/channel.json"
cat > "$root/usr/sbin/elysiumd" <<'MOCK'
#!/bin/sh
case "$1" in
  --system-boot-status)
    if [ -e /tmp/boot-once ]; then rm /tmp/boot-once; echo 'boot mode unavailable: boot mode not initialized' >&2; exit 2; fi
    printf '{"optionalContainersSuppressed":%s}\n' "$(cat /tmp/safe)" ;;
  --application-data-directory)
    echo lookup >> /tmp/calls
    if [ -e /tmp/busy-once ]; then rm /tmp/busy-once; echo 'application data unavailable: Resource temporarily unavailable (os error 11)' >&2; exit 2; fi
    if [ -e /tmp/invalid ]; then echo 'application data unavailable: mounted data identity differs' >&2; exit 2; fi
    echo /mnt/elysium-data/applications/elysium.chat ;;
  *) exit 2 ;;
esac
MOCK
cat > "$root/usr/sbin/sleep" <<'MOCK'
#!/bin/sh
echo delay >> /tmp/delays
MOCK
cat > "$root/usr/sbin/mkdir" <<'MOCK'
#!/bin/sh
for last in "$@"; do :; done
if [ "$last" = ./qq-runtime ]; then
    if [ -e /tmp/race-once ]; then
        rm /tmp/race-once
        /bin/busybox mkdir -p "$last"  # S96 won the create race
    elif [ -e /tmp/detach-once ]; then
        rm /tmp/detach-once
        /bin/busybox umount -l /mnt/elysium-data || exit 1
    fi
fi
exec /bin/busybox mkdir "$@"
MOCK
chmod 0755 "$root/usr/sbin/elysiumd" "$root/usr/sbin/sleep" "$root/usr/sbin/mkdir"
printf 'false\n' > "$root/tmp/safe"
: > "$root/tmp/delays"; : > "$root/tmp/calls"
runner=/usr/sbin/elysium-qq-service
installer=/usr/lib/elysium-chat/native-install
# Even a stale canonical path on the system partition cannot receive files.
if chroot "$root" "$runner" resume; then exit 1; fi
[ "$(cat "$root/tmp/run/elysium-chat-state/status")" = dataUnavailable ]
[ "$(wc -l < "$root/tmp/delays")" = 8 ] && [ ! -s "$root/tmp/calls" ] && [ -z "$(ls -A "$target/$app")" ]
mount --bind "$lab/data" "$target"
touch "$root/tmp/busy-once"
chroot "$root" "$installer" cached
test "$(wc -l < "$root/tmp/calls")" -eq 2
rmdir "$target/$app/qq-runtime"
touch "$root/tmp/race-once" "$root/tmp/boot-once" "$root/tmp/busy-once"
: > "$root/tmp/delays"
# Deliberately withhold the component; that distinct error proves startup passed
# both transient checks and all real credential/profile setup.
if chroot "$root" "$runner" resume; then exit 1; fi
[ "$(cat "$root/tmp/run/elysium-chat-state/status")" = componentMissing ]
[ "$(wc -l < "$root/tmp/delays")" = 2 ] && [ ! -e "$root/tmp/race-once" ]
[ "$(wc -c < "$target/$app/qq-runtime/secrets/web-token")" = 64 ]
touch "$root/tmp/invalid"; : > "$root/tmp/delays"
if chroot "$root" "$runner" resume; then exit 1; fi
[ "$(cat "$root/tmp/run/elysium-chat-state/status")" = dataUnavailable ] && [ ! -s "$root/tmp/delays" ]
rm "$root/tmp/invalid"
printf 'true\n' > "$root/tmp/safe"; : > "$root/tmp/calls"
if chroot "$root" "$runner" resume; then exit 1; fi
[ "$(cat "$root/tmp/run/elysium-chat-state/status")" = safeMode ] && [ ! -s "$root/tmp/calls" ]
# A panel stop also validates Data. A busy boot journal must not lose that stop.
touch "$target/$app/qq-runtime/enabled" "$root/tmp/busy-once"
chroot "$root" /bin/sh -e <<'STOP'
extra_command() { :; }
. /etc/init.d/elysium-chat
running() { return 1; }
stop_managed
[ "$(cat "$state/status")" = stopped ] && [ -f "$state/stop-request" ]
STOP
[ ! -e "$target/$app/qq-runtime/enabled" ] && [ ! -e "$root/tmp/busy-once" ]
# The shipped rc.common acknowledges procd deletion before the process exits.
# Model that reply independently of a writer holding the actual runner lock.
state="$root/tmp/run/elysium-chat-state"
mkdir -p "$root/tmp/lock"
rm -f "$state/stop-request" "$root/usr/sbin/sleep"
printf 'resume\n' > "$target/$app/qq-runtime/enabled"
mkfifo "$root/tmp/qq-shutdown-ready" "$root/tmp/qq-shutdown-stop"
cat >> "$root/lib/functions/procd.sh" <<'PROCD'
procd_lock() { :; }
procd_kill() { echo stop > /tmp/qq-shutdown-stop; }
PROCD
(
    exec 8>"$state/runner.lock"
    flock -x 8
    echo ready > "$root/tmp/qq-shutdown-ready"
    read -r signal < "$root/tmp/qq-shutdown-stop"
    [ "$signal" = stop ]
    sleep 1
    printf 'closed\n' > "$target/$app/qq-runtime/qq/fixture-closed"
) &
writer=$!
read -r ready < "$root/tmp/qq-shutdown-ready"
[ "$ready" = ready ]
# A panel operation owning commands.lock cannot block shutdown.
(
    exec 9>"$state/commands.lock"
    flock -x 9
    timeout 12 chroot "$root" /etc/init.d/elysium-chat shutdown
)
[ "$(cat "$target/$app/qq-runtime/qq/fixture-closed")" = closed ]
[ "$(cat "$target/$app/qq-runtime/enabled")" = resume ] && [ ! -f "$state/stop-request" ]
wait "$writer"
writer=
if chroot "$root" /etc/init.d/elysium-chat start_qr; then exit 1; fi
chroot "$root" "$runner" resume
[ ! -f "$state/start-now" ] && [ -f "$state/shutdown-request" ]
# Stub the vendor processes, preserving the installed native-init/runner path,
# Unix-socket readiness, independent child lifetimes and authorization checks.
printf 'false\n' > "$root/tmp/safe"
runtime="$root/usr/lib/elysium-chat"
mv "$runtime/native-install" "$runtime/native-install.real"
cat > "$runtime/native-install" <<'INSTALL'
#!/bin/sh
if [ "$1" = requested ]; then set -- cached; fi
exec /usr/lib/elysium-chat/native-install.real "$@"
INSTALL
cat > "$runtime/native-jail" <<'JAIL'
#!/bin/sh
set -eu
[ "$1" = qq ]
allow=$ELYSIUM_CHAT_RESTART_ON_QR_STALL
cd qq-runtime/qq
identity=$(/usr/lib/elysium-chat/native-install current-identity)
printf '%s %s %s\n' "$allow" "$$" "$identity" >> /tmp/fixture-launches
read -r result < "/tmp/fixture-return-$allow"
echo "$allow" >> fixture-graceful
exit "$result"
JAIL
cat > "$runtime/browser-runner" <<'BROWSER'
#!/bin/sh
echo start >> /tmp/fixture-browser
BROWSER
chmod 0755 "$runtime/native-install" "$runtime/native-jail" "$runtime/browser-runner"
mkfifo "$root/tmp/fixture-return-1" "$root/tmp/fixture-return-0"
python3 "$(dirname "$0")/native_chat_relaunch.py" "$root" "$files/qq-native.py"
# A lazy unmount immediately after authorization must leave the underlying
# system partition untouched. Relative writes stay on the verified open cwd.
touch "$root/tmp/detach-once"
chroot "$root" "$installer" cached
[ ! -e "$root/tmp/detach-once" ] && [ -z "$(ls -A "$target/$app")" ]
echo 'OpenWrt data startup, manual stop, shutdown flush barrier, preserved resume flag and mount detachment verified.'
