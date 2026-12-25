#!/bin/sh
# Client ingress for world-core. Only the named interface is intercepted.
# start installs guard and diversion together; stop explicitly releases the interface.
set -eu

fail() { echo "world-core transparent: $*" >&2; exit 1; }
[ "$#" -eq 3 ] || [ "$#" -eq 4 ] || fail "usage: transparent.sh start|stop INTERFACE PORT [DNS_PORT]"
action=$1
lan=$2
port=$3
dns_port=${4:-}
system=0
case "$action" in
    system-start|system-stop|system-guard) system=1; action=${action#system-};;
    start|stop) ;;
    *) fail "invalid operation";;
esac
if [ "$system" = 1 ] && [ "$#" != 4 ]; then fail "system ingress requires DNS"; fi
case "$lan" in ''|lo|-*|*[!a-zA-Z0-9_.-]*) fail "invalid protected interface";; esac
[ "${#lan}" -le 15 ] || fail "invalid protected interface"
case "$port" in ''|0*|*[!0-9]*) fail "invalid listener port";; esac
[ "${#port}" -le 5 ] && [ "$port" -le 65535 ] || fail "invalid listener port"
if [ "$#" -eq 4 ]; then
    case "$dns_port" in ''|0*|*[!0-9]*) fail "invalid DNS listener port";; esac
    [ "${#dns_port}" -le 5 ] && [ "$dns_port" -le 65535 ] && [ "$dns_port" != 53 ] && [ "$dns_port" != "$port" ] || fail "invalid DNS listener port"
fi

table=elysium_world_core_v1
rt=11011
priority=11011
mark=0x40000000
metric=40287
owner="world-core-v1 $lan $port"
[ "$system" = 0 ] || owner="elysium.world $lan $port"
umask 077
# Serialize start and stop per network namespace, including distinct guest netns which share /run.
namespace=$(readlink /proc/self/ns/net 2>/dev/null) || namespace=initial
lock="/var/run/elysium-world-core-$namespace"
mkdir "$lock" 2>/dev/null || fail "another change holds $lock"
trap 'rmdir "$lock"' EXIT
trap 'exit 1' HUP INT TERM

tables=$(nft list tables) || fail "cannot read nftables"
owned=0
if printf '%s\n' "$tables" | grep -Fxq "table inet $table"; then
    rules=$(nft list chain inet "$table" owner) || fail "existing nft table is not owned"
    printf '%s\n' "$rules" | grep -Fq "comment \"$owner\"" || fail "existing instance belongs to a different interface or port"
    owned=1
fi

rule_state() {
    entries=$(ip "$1" rule show) || return 1
    printf '%s\n' "$entries" | awk -v pref="$priority:" '$1 == pref'
}

route_state() {
    # "table all" also succeeds when the private table does not yet exist.
    entries=$(ip "$1" route show table all) || return 1
    printf '%s\n' "$entries" | awk -v n="$rt" '{for(i=1;i<NF;i++) if($i=="table" && $(i+1)==n){ print; break; }}'
}

check_family() {
    route=$(route_state "$1") || fail "cannot inspect $1 routes"
    rule=$(rule_state "$1") || fail "cannot inspect $1 policy rules"
    if [ "$owned" = 0 ]; then
        [ -z "$route$rule" ] || fail "$1 route table or priority already occupied"
        return
    fi
    if [ -n "$route" ]; then
        printf '%s\n' "$route" | awk -v metric="$metric" '
            $1=="local" && ($2=="default" || $2=="::/0" || $2=="0.0.0.0/0") {
                for(i=3;i<NF;i++) { if($i=="dev" && $(i+1)=="lo") dev=1; if($i=="metric" && $(i+1)==metric) met=1 }
            } END {exit !(NR==1 && dev && met)}' || fail "foreign $1 route"
    fi
    if [ -n "$rule" ]; then
        printf '%s\n' "$rule" | awk -v m="$mark/$mark" -v lan="$lan" -v n="$rt" '
            { for(i=2;i<NF;i++) { if($i=="fwmark" && $(i+1)==m) mark=1; if($i=="iif" && $(i+1)==lan) iff=1; if($i=="lookup" && $(i+1)==n) rt=1 } }
            END {exit !(NR==1 && mark && iff && rt)}' || fail "foreign $1 policy rule"
    fi
}

if [ "$action" = stop ] && [ "$owned" = 0 ]; then exit 0; fi
# The early forwarding guard requires neither the interface nor a free policy
# routing table. A conflicting rule can prevent start but must not open WAN.
if [ "$action" != guard ]; then
    check_family -4
    check_family -6
fi

if [ "$action" != stop ]; then
    replace=
    if [ "$owned" = 1 ]; then replace="delete table inet $table"; fi
    # The production guard is also needed before netifd creates the LAN. It
    # permits bridged/local peers and the management UI while locking WAN and DNS.
    lan_forward=
    lan_capture=
    dns_other=
    if [ "$system" = 1 ]; then
        dns_other="add rule inet $table local_guard iifname != \"$lan\" iifname != \"lo\" meta l4proto { tcp, udp } th dport $dns_port counter drop"
        lan_forward="add rule inet $table guard iifname \"$lan\" oifname \"$lan\" ip daddr != 198.18.0.0/15 return
add rule inet $table guard iifname \"$lan\" oifname \"$lan\" ip6 daddr != fdfe:dcba:9876::/96 return"
        lan_capture="add rule inet $table capture ip daddr 127.0.0.0/8 drop
add rule inet $table capture ip6 daddr ::1 drop
add rule inet $table capture fib daddr type local return
add rule inet $table capture ip daddr != 198.18.0.0/15 fib daddr oifname \"$lan\" return
add rule inet $table capture ip6 daddr != fdfe:dcba:9876::/96 fib daddr oifname \"$lan\" return"
    fi
    if [ "$action" = guard ] || { [ "$owned" = 0 ] && [ -n "$dns_port" ]; }; then
        nft -f - <<NFT
$replace
create table inet $table
add chain inet $table owner { comment "$owner"; }
add chain inet $table guard { type filter hook forward priority -151; policy accept; }
$lan_forward
add rule inet $table guard iifname "$lan" counter drop
add chain inet $table local_guard { type filter hook input priority -151; policy accept; }
$dns_other
add rule inet $table local_guard iifname "$lan" meta l4proto { tcp, udp } th dport { 53, $dns_port } counter drop
NFT
        [ "$action" != guard ] || exit 0
        owned=1
    fi
    ip link show dev "$lan" >/dev/null || fail "protected interface unavailable"
    # Existing offloaded flows can skip PREROUTING and FORWARD altogether. This isolated
    # integration does not take ownership of flowtables created by another controller.
    flows=$(nft list flowtables) || fail "cannot inspect flow offload"
    if printf '%s\n' "$flows" | grep -Eq '(^|[[:space:]])flowtable[[:space:]]'; then
        fail "flow offload present in this namespace; cannot guarantee fixed-exit protection"
    fi
    # Reconcile all owned chains even when a previous setup already exists.
    # Deletion and recreation occur in one netlink transaction.
    replace=
    if [ "$owned" = 1 ]; then replace="delete table inet $table"; fi
    dns_capture=
    dns_local=
    udp_capture=
    if [ -n "$dns_port" ]; then
        # Destination NAT also reverses the source on replies to a client using
        # an external resolver address. The IPv6 DNS socket is bound to the LAN
        # interface and retains the translated destination address for UDP replies.
        # Sort ahead of fw4's standard -100 dstnat chain. Linux still performs
        # the actual translation after the ordinary -151 prerouting filter.
        # SYN_RECV request sockets need not expose the listener mark at INPUT.
        # Authenticate each SYN, then admit only non-SYN traffic of that TCP
        # connection. UDP can rebind the same tuple, so check its socket each time.
        dns_capture="add chain inet $table dns { type nat hook prerouting priority -101; policy accept; }
add rule inet $table dns iifname \"$lan\" meta l4proto { tcp, udp } th dport 53 redirect to :$dns_port
add chain inet $table local_guard { type filter hook input priority -151; policy accept; }
$dns_other
add rule inet $table local_guard iifname != \"$lan\" return
add rule inet $table local_guard ct status dnat ct original proto-dst 53 tcp dport $dns_port tcp flags & syn == syn socket mark 0x02000000 ct mark set ct mark | 0x02000000 return
add rule inet $table local_guard ct status dnat ct original proto-dst 53 tcp dport $dns_port tcp flags & syn == 0 ct state established ct mark & 0x02000000 == 0x02000000 return
add rule inet $table local_guard ct status dnat ct original proto-dst 53 udp dport $dns_port socket mark 0x02000000 return
add rule inet $table local_guard meta l4proto { tcp, udp } ct original proto-dst 53 counter drop
add rule inet $table local_guard meta l4proto { tcp, udp } th dport 53 counter drop
add rule inet $table local_guard fib daddr type local meta l4proto { tcp, udp } th dport $dns_port counter drop"
        # Bypass TPROXY for original DNS only. The later INPUT and FORWARD guards
        # close both paths if translation is absent (including existing conntrack).
        dns_local="add rule inet $table capture meta l4proto { tcp, udp } th dport 53 return"
        udp_capture="add rule inet $table capture meta nfproto ipv4 meta l4proto udp meta mark set meta mark | $mark tproxy ip to 127.0.0.1:$port counter accept
add rule inet $table capture meta nfproto ipv6 meta l4proto udp meta mark set meta mark | $mark tproxy ip6 to [::1]:$port counter accept"
    fi
    nft -f - <<NFT
$replace
create table inet $table
add chain inet $table owner { comment "$owner"; }
$dns_capture
add chain inet $table capture { type filter hook prerouting priority -151; policy accept; }
add chain inet $table guard { type filter hook forward priority -151; policy accept; }
$lan_forward
add rule inet $table guard iifname "$lan" counter drop
add rule inet $table capture iifname != "$lan" return
add rule inet $table capture meta nfproto ipv4 udp sport 68 udp dport 67 fib daddr type { local, broadcast } return
add rule inet $table capture meta nfproto ipv6 udp sport 546 udp dport 547 ip6 daddr { fe80::/10, ff02::1:2 } return
add rule inet $table capture meta nfproto ipv6 ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } return
$dns_local
$lan_capture
add rule inet $table capture fib daddr type { local, broadcast, multicast, anycast } counter drop
add rule inet $table capture ip daddr { 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4 } counter drop
add rule inet $table capture ip6 daddr { ::, ::1, fe80::/10, ff00::/8 } counter drop
add rule inet $table capture meta nfproto ipv4 meta l4proto tcp meta mark set meta mark | $mark tproxy ip to 127.0.0.1:$port counter accept
add rule inet $table capture meta nfproto ipv6 meta l4proto tcp meta mark set meta mark | $mark tproxy ip6 to [::1]:$port counter accept
$udp_capture
add rule inet $table capture counter drop
NFT
    # A partial setup leaves the nft guard armed. Retry the same start to repair missing resources.
    for family in -4 -6; do
        route=$(route_state "$family") || fail "cannot inspect $family routes"
        rule=$(rule_state "$family") || fail "cannot inspect $family policy rules"
        if [ -z "$route" ]; then
            ip "$family" route add local default dev lo table "$rt" metric "$metric"
        fi
        if [ -z "$rule" ]; then
            ip "$family" rule add pref "$priority" iif "$lan" fwmark "$mark/$mark" lookup "$rt"
        fi
    done
else
    # Keep forwarding blocked until both families' routing objects have been removed.
    for family in -4 -6; do
        rule=$(rule_state "$family") || fail "cannot inspect $family policy rules"
        route=$(route_state "$family") || fail "cannot inspect $family routes"
        if [ -n "$rule" ]; then
            ip "$family" rule del pref "$priority" iif "$lan" fwmark "$mark/$mark" lookup "$rt"
        fi
        if [ -n "$route" ]; then
            ip "$family" route del local default dev lo table "$rt" metric "$metric"
        fi
    done
    nft delete table inet "$table"
fi
