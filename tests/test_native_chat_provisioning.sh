#!/bin/sh
# Exercise the installed OpenWrt userspace with no network uplink or container engine.
# Supply the release rootfs and the pinned QQ archive. For an upgrade check,
# prepare a synthetic installation once with --save-installed and pass its
# native-r1206 directory as --installed when booting the newer firmware.
set -eu
if [ "${1:-}" != --private ]; then
    [ "$(id -u)" = 0 ] && { [ "$#" = 2 ] || [ "$#" = 4 ]; } || exit 2
    exec unshare --mount --net --pid --fork --mount-proc --kill-child --propagation private /bin/sh "$0" --private "$@"
fi
base=$(realpath "$2")
archive=$(realpath "$3")
[ "$base" != / ] && [ -f "$archive" ] || exit 2
mode=${4:-fresh}
case "$mode" in
    fresh) ;;
    --save-installed|--installed) sample=$(realpath "$5"); [ -d "$sample" ] && [ "$sample" != / ] || exit 2 ;;
    *) exit 2 ;;
esac
ip link set lo up
lab=$(mktemp -d /tmp/elysium-native-boot.XXXXXXXX)
root="$lab/root"
service=
cleanup() {
    [ -z "$service" ] || { kill "$service" 2>/dev/null || :; wait "$service" 2>/dev/null || :; }
    umount -R "$root" 2>/dev/null || :
    umount "$lab/lower" 2>/dev/null || :
    # Never traverse a remaining mount, including the shared read-only input.
    if ! findmnt -rn -o TARGET | grep -Fq "$lab/"; then rm -rf -- "$lab"; fi
}
trap cleanup EXIT
mkdir -p "$root" "$lab/upper" "$lab/work" "$lab/lower"
if [ -f "$base" ]; then
    mount -o ro,loop,noload "$base" "$lab/lower"
    base="$lab/lower"
fi
[ -f "$base/etc/openwrt_release" ] && [ -x "$base/usr/lib/elysium-chat/native-jail" ]
mount -t overlay overlay -o "lowerdir=$base,upperdir=$lab/upper,workdir=$lab/work" "$root"
data="$root/mnt/elysium-data"
app="$data/applications/elysium.chat"
mkdir -p "$lab/data" "$data" "$root/tmp/run" "$root/proc" "$root/dev" "$root/sys"
mount --bind "$lab/data" "$data"
mount -o remount,bind,noexec,nosuid,nodev "$data"
mount -t proc proc "$root/proc"
mount -t sysfs -o ro,nosuid,nodev,noexec sysfs "$root/sys"
for dev in null zero random urandom full tty; do
    touch "$root/dev/$dev"
    mount --bind "/dev/$dev" "$root/dev/$dev"
done
rm -f "$root/usr/bin/docker" "$root/usr/bin/dockerd"
[ ! -S "$root/tmp/run/docker.sock" ]
mkdir -p "$app/components" "$app/qq-runtime/qq" "$root/etc/elysium/update"
rm -f "$root/etc/elysium/update/channel.json"
chroot "$root" /bin/sh -c 'printf "127.0.0.1 localhost\n" > /etc/hosts'
printf 'nameserver 127.0.0.1\n' > "$root/tmp/resolv.conf"
printf '%s\n' '{"persona":{"name":"fixture"},"rules":{"trigger":"manual"},"contacts":{"accountId":""}}' > "$app/settings.json"
printf '%s\n' "existing profile" > "$app/qq-runtime/qq/fixture-existing-data"
before=$(sha256sum "$app/settings.json" "$app/qq-runtime/qq/fixture-existing-data")
cat > "$root/usr/sbin/elysiumd" <<'EOF'
#!/bin/sh
case "$1" in
    --system-boot-status) printf '{"optionalContainersSuppressed":%s}\n' "$(cat /tmp/safe)" ;;
    --application-data-directory) [ "$2" = elysium.chat ] && echo /mnt/elysium-data/applications/elysium.chat ;;
    *) exit 3 ;;
esac
EOF
chmod 0755 "$root/usr/sbin/elysiumd"
printf 'true\n' > "$root/tmp/safe"
if chroot "$root" /usr/sbin/elysium-qq-service qr; then echo "Unexpected startup in safe mode" >&2; exit 1; fi
[ "$(cat "$root/tmp/run/elysium-chat-state/status")" = safeMode ]
printf 'false\n' > "$root/tmp/safe"
timing="first-time migration"
runtime="$app/qq-runtime/native-r1206"
if [ "$mode" = --installed ]; then
    case "$(cat "$sample/.elysium-ready")" in r1206:*|native-v1:*) ;; *) exit 1 ;; esac
    mkdir "$runtime"
    mount --bind "$sample" "$runtime"
    mount -o remount,ro,bind "$runtime"
    original_module=$(sha256sum "$runtime/opt/elysium-qq-shell/napcat.mjs")
    # Previously published adapters remain available for rollback.
    : > "$lab/previous-adapters.sha256"
    for slot in native-login-r1214 native-login-v2 native-login-v3 native-login-v4 native-login-v5 native-login-v6; do
        previous="$(dirname "$sample")/$slot"
        [ -f "$previous/.ready" ] || continue
        old_adapter="$app/qq-runtime/$slot"
        mkdir "$old_adapter"
        mount --bind "$previous" "$old_adapter"
        mount -o remount,ro,bind "$old_adapter"
        sha256sum "$old_adapter/.ready" "$old_adapter/napcat.mjs" >> "$lab/previous-adapters.sha256"
    done
    timing="existing native installation, archive unavailable"
    # The panel must be able to observe acceptance before procd dispatches.
    chroot "$root" /bin/sh -e <<'COMMAND'
extra_command() { :; }
. /etc/init.d/elysium-chat
running() { return 1; }
start() { [ "$1" = resume ] && [ "$(cat "$state/status")" = starting ] && [ ! -e "$state/stop-request" ]; }
write_status stopped
: > "$state/stop-request"
start_qr
start() { return 1; }
if start_qr; then exit 1; fi
[ "$(cat "$state/status")" = runtimeFailed ]
COMMAND
else
    name=$(chroot "$root" jsonfilter -i /usr/lib/elysium-chat/component.json -e '@.filename')
    touch "$app/components/$name"
    mount --bind "$archive" "$app/components/$name"
    mount -o remount,ro,bind "$app/components/$name"
    if [ "$mode" = --save-installed ]; then
        [ -z "$(ls -A "$sample")" ] || exit 2
        mount --bind "$sample" "$app/qq-runtime"
        mount -o remount,bind,noexec,nosuid,nodev "$app/qq-runtime"
        chroot "$root" /usr/lib/elysium-chat/native-install cached
        [ -f "$runtime/.elysium-ready" ]
        echo 'Created verified native installation for in-place upgrade.'
        exit 0
    fi
fi
started=$(date +%s)
# Boot the supervisor with a real namespace root. A plain chroot here would
# prevent unprivileged Chromium from creating a user namespace even if the
# guest runtime itself had selected its root correctly.
unshare --mount --propagation private python3 - "$root" "$mode" > "$lab/service.log" 2>&1 <<'BOOT' &
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
os.chdir(sys.argv[1])
if libc.syscall(155, b".", b".") or libc.umount2(b".", 2):  # x86-64 pivot_root, MNT_DETACH
    raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
os.chdir("/")
os.execv("/usr/sbin/elysium-qq-service", ["elysium-qq-service", "resume" if sys.argv[2] == "--installed" else "qr"])
BOOT
service=$!
# QQ and NapCat's management listener must run as actual processes. No access
# to a real account or QQ's upstream service is available in this namespace.
if ! python3 - "$root" "$service" "$mode" <<'PY'
from pathlib import Path
import hashlib, os, socket, sys, time
root, service = Path(sys.argv[1]), int(sys.argv[2])
end = time.monotonic() + 240
while time.monotonic() < end:
    if not Path(f"/proc/{service}").exists() or Path(f"/proc/{service}/stat").read_text().split(") ")[1][0] == "Z":
        raise SystemExit("native QQ supervisor exited before accepting connections")
    try:
        with socket.create_connection(("127.0.0.1", 6099), 0.2): pass
        if not (root / "tmp/run/elysium-chat/control.sock").is_socket():
            raise OSError("worker has not opened control socket")
        # Readiness of local interfaces alone cannot establish a QQ login.
        qq = []
        for p in Path("/proc").glob("[0-9]*"):
            try:
                exe = os.readlink(p / "exe")
                if not exe.endswith("/opt/QQ/qq"): continue
                status = (p / "status").read_text()
                if int(status.split("Uid:")[1].split()[1]) == 1000 and os.stat(p/"ns/net").st_ino == os.stat("/proc/self/ns/net").st_ino:
                    qq.append(p)
            except (OSError, IndexError): pass
        if qq: break
    except OSError: pass
    time.sleep(.2)
else:
    raise SystemExit("local QQ management endpoint, host network or worker did not become ready")
guest = qq[0] / "root"
# The login adapter can be updated independently of the OS release counter.
adapter = guest / "opt/elysium-qq-shell/napcat.mjs"
staged = root / "mnt/elysium-data/applications/elysium.chat/qq-runtime/native-login-v7/napcat.mjs"
assert os.stat(adapter).st_ino == os.stat(staged).st_ino and os.statvfs(adapter).f_flag & os.ST_RDONLY
print("Read-only live adapter SHA-256", hashlib.sha256(adapter.read_bytes()).hexdigest())
base = root / "mnt/elysium-data/applications/elysium.chat/qq-runtime/native-r1206"
for rel in ("etc/machine-id", "var/lib/dbus/machine-id", "etc/hostname"):
    same = (guest / rel).read_bytes()
    assert same and same == (base / rel).read_bytes()
print("Native machine identity and hostname match the installed base.")
if sys.argv[3] == "--installed":
    assert os.readlink(guest / "etc/resolv.conf") == "/run/elysium-resolver/resolv.conf"
    resolver = guest / "run/elysium-resolver/resolv.conf"
    assert resolver.read_text() == "nameserver 127.0.0.1\n"
    source = root / "tmp/resolv.conf"
    replacement = source.with_name("resolv.fixture")
    replacement.write_text("nameserver ::1\n")
    os.replace(replacement, source)
    deadline = time.monotonic() + 5
    while resolver.read_text() != "nameserver ::1\n":
        if time.monotonic() > deadline:
            raise SystemExit("running QQ kept the old resolver after host replacement")
        time.sleep(0.05)
    print("Atomic host DNS replacement reached the running QQ process.")
PY
then
    tail -35 "$lab/service.log" >&2
    cat "$root/tmp/run/elysium-chat-state/status" >&2 || :
    exit 1
fi
printf 'Native QQ and worker started from the upgrade root in %ss (%s).\n' "$(( $(date +%s) - started ))" "$timing"
kill "$service"
wait "$service" || :
service=
grep -E 'qq shutdown exit=0 fallback=none elapsed-ms=[0-9]+' "$lab/service.log" || { tail -10 "$lab/service.log" >&2; exit 1; }
[ "$before" = "$(sha256sum "$app/settings.json" "$app/qq-runtime/qq/fixture-existing-data")" ]
if [ "$mode" = --installed ]; then
    [ "$original_module" = "$(sha256sum "$runtime/opt/elysium-qq-shell/napcat.mjs")" ]
    if [ -s "$lab/previous-adapters.sha256" ]; then sha256sum -c "$lab/previous-adapters.sha256"; fi
fi
if ss -lnt | grep -qE '127\.0\.0\.1:6099[[:space:]]'; then echo "Orphan QQ listener" >&2; exit 1; fi
echo 'Docker absent, native QQ uid/host network, clean stop, existing profile settings and reply rules verified.'
