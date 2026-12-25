# Shared by World procd and the early fail-closed guard.
world_lan() {
    local lan
    lan=$(uci -q get network.lan.device || uci -q get network.lan.ifname) || lan=br-lan
    case "$lan" in ''|lo|-*|*[!A-Za-z0-9_.-]*) return 1;; esac
    [ "${#lan}" -le 15 ] && printf '%s\n' "$lan"
}
world_network() {
    local lan
    lan=$(world_lan) || return 1
    sh /usr/share/elysium/world/transparent.sh "system-$1" "$lan" 17893 17894
}
world_check_offload() {
    local option value flows
    for option in flow_offloading flow_offloading_hw; do
        value=$(uci -q get "firewall.@defaults[0].$option" || :)
        case "$value" in
            1|on|yes|true|enabled) echo world_flow_offload_incompatible >&2; return 78;;
        esac
    done
    flows=$(nft list flowtables) || return 1
    if printf '%s\n' "$flows" | grep -Eq '(^|[[:space:]])flowtable[[:space:]]'; then
        echo world_flow_offload_incompatible >&2; return 78
    fi
}
private_world_dir() {
    if [ ! -d "$1" ]; then mkdir -m 700 "$1" || return 1; fi
    [ ! -L "$1" ] && [ -d "$1" ] || return 1
    # BusyBox on the production image provides ls and awk, without the stat applet.
    LC_ALL=C ls -nd "$1" | awk '$1 == "drwx------" && $3 == "0" { ok = 1 } END { exit !ok }'
}
