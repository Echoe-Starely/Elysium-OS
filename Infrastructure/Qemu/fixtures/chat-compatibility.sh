set -eu
image_file=/mnt/elysium-data/files/elysium-chat-fixture.tar
policy_file=/mnt/elysium-data/files/elysium-chat-chrome-seccomp.json
image_tag=elysium/chat:0.1.55
system_manifest=sha256:234d2ff113ede4ee12e942eaedd83dc2bd7114fcdc54ff7560594ce670a87e05
index_manifest=sha256:87a8fd8b24481ae3921109a2f77ea58ec0d68eefeb3dfb4ad0b303c2010b5ebd
classic_image=sha256:d28c8e39f89cc7221c6c65a7134ba3b934950ef9d011bdbb0bb1edd7889418ed
cat <<'SHA256' | sha256sum -c -
2bc4f1a0ba760aa3ffc21f8639a934d0bf2670eb1122def5dce3dd3ffd0df66d  /mnt/elysium-data/files/elysium-chat-fixture.tar
c9f653ae6bfc4cd05c249fcd85b1742a9b36d7bb627cfe663806174b7fa6bb67  /mnt/elysium-data/files/elysium-chat-chrome-seccomp.json
SHA256
docker image load --input "$image_file"
loaded="$(docker image inspect --format '{{.Id}}' "$image_tag")"
case "$loaded" in
    "$classic_image"|"$system_manifest"|"$index_manifest") ;;
    *) echo "Unexpected loaded image identity: $loaded"; exit 41 ;;
esac
test "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image_tag")" = linux/amd64
printf '%s\n' 'CHAT_RELEASE_IMPORTED'
probe_name=elysium-chat-browser-fixture
health_name=elysium-chat-health-fixture
volume=elysium-chat-data-fixture
if docker container inspect "$probe_name" >/dev/null 2>&1 ||
   docker container inspect "$health_name" >/dev/null 2>&1 ||
   docker volume inspect "$volume" >/dev/null 2>&1; then
    echo 'The diagnostic names already exist.'
    exit 40
fi
cleanup() {
    docker rm -fv "$probe_name" "$health_name" >/dev/null 2>&1 || true
    docker volume rm "$volume" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 1' INT TERM
start_probe() {
    docker create --name "$probe_name" --network none --read-only \
        --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges:true \
        --security-opt "seccomp=$policy_file" --shm-size 256m \
        --tmpfs /tmp:rw,nosuid,nodev,size=96m,mode=1777 --env HOME=/tmp \
        --entrypoint /bin/sh "$image_tag" -ec '
            browser=/opt/elysium/chrome/chrome
            if [ ! -x "$browser" ]; then
                echo "The pinned browser executable is missing."
                exit 46
            fi
            /usr/bin/timeout 60 "$browser" --headless --disable-gpu --no-first-run \
                --disable-background-networking --allow-chrome-scheme-url \
                --user-data-dir=/tmp/probe --dump-dom chrome://sandbox
        ' >/dev/null || return
    test "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$probe_name")" = none || return
    docker start -a "$probe_name" || return
    test "$(docker inspect --format '{{.State.ExitCode}}' "$probe_name")" = 0
}
mkdir -m 700 /tmp/elysium-chat-browser-fixture
probe_output=/tmp/elysium-chat-browser-fixture/result.html
if ! start_probe >"$probe_output" 2>&1; then
    tail -n 24 "$probe_output"
    exit 42
fi
sandbox_verified=false
if grep -Fq 'You are adequately sandboxed.' "$probe_output" &&
   tr -d '\r\n' <"$probe_output" | grep -Eqi 'Seccomp-BPF sandbox([^<]|<[^>]*>){0,50}Yes'; then
    sandbox_verified=true
    echo CHAT_BROWSER_SANDBOX_CONFIRMED
else
    grep -Ei 'sandbox|seccomp|title|ERR_' "$probe_output" | cut -c1-300 | tail -n 18
fi
docker rm -v "$probe_name" >/dev/null
docker volume create --label com.elysium.os.fixture=chat-compatibility "$volume" >/dev/null
CHAT_ADMIN_TOKEN="$(hexdump -n 24 -e '24/1 "%02x"' /dev/urandom)"
export CHAT_ADMIN_TOKEN
docker run -d --name "$health_name" --network none --security-opt no-new-privileges:true \
    --security-opt "seccomp=$policy_file" --shm-size 256m \
    --mount "type=volume,source=$volume,target=/data" \
    --env CHAT_ADMIN_TOKEN --env CHAT_PUBLIC_ORIGIN=http://127.0.0.1:8787 "$image_tag" >/dev/null
unset CHAT_ADMIN_TOKEN
test "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$health_name")" = none
for check in $(seq 1 45); do
    if docker exec "$health_name" /usr/local/bin/elysium-chat-server --healthcheck; then
        echo CHAT_LOOPBACK_HEALTH_READY
        if [ "$sandbox_verified" != true ]; then exit 43; fi
        exit 0
    fi
    if [ "$(docker inspect --format '{{.State.Running}}' "$health_name")" != true ]; then
        docker inspect --format 'Chat exited with status {{.State.ExitCode}}' "$health_name"
        exit 44
    fi
    sleep 1
done
echo 'Chat loopback health did not become ready within the compatibility probe.'
exit 45
