#!/bin/bash
# Lane G, HA v2: a DHCP client renews exactly while the router pair switches (design-v2.md R10 / D5, slice 3 "DHCP continuity").
#
# Real keepalived pair (the product's v2 config + notify script, vmac interfaces hav4_51/hav6_51), a real dnsmasq WARM on both members,
# bound (bind-dynamic) to the vmac interfaces only, so it answers only on the member that owns the VIP (the standby's vmac has no
# address: dnsmasq has no subnet for it and stays silent). A real DHCP client in a client netns holds a lease with a short T1/T2.
# The switch is fired from the client's packets (tcpdump) at the moment of the renewal, or at a chosen offset from the predicted renewal.
#
#   lane-g-ha-dhcp.sh ci                                   the CI set: few runs per cell + the controls that must fail
#   lane-g-ha-dhcp.sh cell CLIENT FAM FAULT VARIANT RUNS OUTDIR
#       CLIENT  dhcpcd | dhclient | udhcpc (udhcpc: v4 only)
#       FAM     4 | 6
#       FAULT   planned (SIGTERM of the owner's keepalived) | kill (every process of the owner SIGKILLed, its LAN link down)
#               | link (owner's LAN link pulled, processes alive)
#       VARIANT sync      standby dnsmasq restarted, on every change, from a copy of the owner's lease file with expiries pushed out by one
#                         lease time (the product design: lease file sync over the sync link)
#               syncraw   like sync, but the imported leases keep their expiry (shows why the expiry must be refreshed, DHCPv6)
#               nosync    standby lease file EMPTY, same config (dnsmasq rebuilds from the renewal: --dhcp-authoritative)
#               diff      CONTROL (v4): standby holds the client's address leased to ANOTHER client (different lease state)
#               nonauth   CONTROL: standby lease file empty AND dnsmasq without --dhcp-authoritative
#               unbound   CONTROL: no dnsmasq on the standby
#               duid      CONTROL (v6): standby has another DHCPv6 server DUID
#   The runs cycle through trigger kinds (TRIGGERS below): at, atdrop, sw:X, rb:X.
#       at      fire when the client's renewal request is seen on the wire (the owner usually answered already)
#       atdrop  the owner drops DHCP input from T1-1.5 s on, so the request that triggers the switch is never answered by it
#       sw:X    fire X seconds from the predicted renewal (last ACK + T1); X<0: the switch is before the renewal
#       rb:X    the owner is deaf from T1-1.5 s (unicast renewals unanswered), fire at T2+X: the client's REBIND meets the switch
# Env: T1 (20) T2 (35) ADVERT_MS (100) PATRONUS (binary) KEEP=1 (keep the work dir) DEBUG=1
# Output: OUTDIR/CLIENT-FAM-FAULT-VARIANT.tsv one line per run, and .pcap
set -euo pipefail
if [[ ${1:-} != inside ]]; then
    exec unshare --mount --net --pid --fork --mount-proc bash "$0" inside "$@"
fi
shift
MODE=${1:-ci}
T1=${T1:-20}
T2=${T2:-35}
ADVERT=${ADVERT_MS:-100}
mount --make-rprivate /
mkdir -p /run/netns
mount -t tmpfs tmpfs /run
mkdir -p /run/netns /run/patronus
work=$(mktemp -d)
cleanup() {
    local f
    for f in "${work:?}"/*.pid "${work:?}"/*.vrrp; do
        if [[ -s $f ]]; then kill -KILL "$(cat "$f")" 2>/dev/null || true; fi
    done
    for f in $(cat "${work:?}/bg.pids" 2>/dev/null); do kill "$f" 2>/dev/null || true; done
    if [[ -z ${KEEP:-} ]]; then rm -rf "${work:?}"; else echo "work dir kept: $work"; fi
}
trap cleanup EXIT
PAT=${PATRONUS:-}
if [[ -z $PAT ]]; then
    for c in /w/pcli /t/patronus ./target/debug/patronus-cli ./patronus; do [[ -x $c ]] && PAT=$c && break; done
fi
[[ -x $PAT ]] || { echo "FAIL: no patronus binary (set PATRONUS)"; exit 1; }
mkdir -p /usr/local/bin
ln -sf "$(readlink -f "$PAT")" /usr/local/bin/patronus
for t in keepalived dnsmasq tcpdump nft ip awk; do command -v $t >/dev/null || { echo "FAIL: $t missing"; exit 1; }; done

VRID=51
BASE=lan0
FAM=4
fail() { echo "FAIL: $*" >&2; exit 1; }
wait_for() { local n=$(($1 * 20)); shift; for ((i = 0; i < n; i++)); do "$@" && return 0; sleep 0.05; done; return 1; }
N() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
bgp() { "$@" & echo $! >>"${work:?}/bg.pids"; }
now() { echo "$EPOCHREALTIME"; }
add() { awk 'BEGIN{s = 0; for (i = 1; i < ARGC; i++) s += ARGV[i]; printf "%.3f", s}' "$@"; }

# ---- topology: lan bridge, members a and b, client c ----
ip link add name lanbr type bridge
ip link set lanbr up
for m in a b c d; do
    ip netns add $m
    ip -n $m link set lo up
    ip link add p-$m type veth peer name $BASE netns $m
    ip link set p-$m master lanbr up
    ip -n $m link set $BASE up
done
ip -n a addr add 10.77.0.2/24 dev $BASE
ip -n b addr add 10.77.0.3/24 dev $BASE
N c sysctl -qw net.ipv6.conf.all.forwarding=0 net.ipv6.conf.$BASE.accept_ra=0 net.ipv6.conf.$BASE.accept_dad=0

has_addr() { local o; o=$(N "$1" ip addr show 2>/dev/null) || return 1; grep -q "$2" <<<"$o"; }
has_link() { local o; o=$(N "$1" ip link show "$2" 2>/dev/null) || return 1; [[ -n $o ]]; }
# the owner: has the VIP AND a live lower layer (a killed or pulled-off member keeps the VIP on its dead vmac: R7)
owner_of() {
    local m o
    for m in a b; do
        if has_addr $m 'inet 10.77.0.1/24'; then
            o=$(N $m ip link show hav4_$VRID 2>/dev/null) || continue
            if grep -q LOWER_UP <<<"$o"; then echo $m; return 0; fi
        fi
    done
    return 1
}
other() { if [[ $1 == a ]]; then echo b; else echo a; fi; }

write_member() { # MEMBER PRIORITY PEER OWN
    local m=$1
    "$PAT" ha-identity notify-script --vrid $VRID >"$work/notify-$m"
    chmod 755 "$work/notify-$m"
    "$PAT" ha-identity render --base $BASE --vrid $VRID --priority "$2" --advert-ms "$ADVERT" --vip 10.77.0.1/24 --vip fd77::1/64 \
        --unicast-src "$4" --unicast-peer "$3" --router-id "m-$m" --no-preempt --notify-script "$work/notify-$m" >"$work/ka-$m.conf"
}
# dnsmasq: DHCP only, bound to the virtual interfaces. The standby's vmac interface has no address: no subnet, no answer.
write_dnsmasq() { # MEMBER [DUID_HEX]
    local m=$1 duid=${2:-0a:0b:0c:0d} AUTH=dhcp-authoritative
    if [[ -f $work/nonauth-$m ]]; then AUTH="# not authoritative"; fi
    cat >"$work/dnsmasq-$m.conf" <<CONF
port=0
user=root
group=root
bind-dynamic
interface=hav4_$VRID
interface=hav6_$VRID
${AUTH}
no-ping
dhcp-leasefile=$work/lease-$m
dhcp-range=10.77.0.100,10.77.0.${DHCP_END:-110},255.255.255.0,2m
dhcp-range=fd77::100,fd77::1ff,64,2m
dhcp-option=option:router,10.77.0.1
dhcp-option=option:T1,$T1
dhcp-option=option:T2,$T2
dhcp-duid=1234,$duid
log-dhcp
log-facility=$work/dnsmasq-$m.log
pid-file=
CONF
}
start_dnsmasq() { # MEMBER [DUID]
    write_dnsmasq "$1" "${2:-0a:0b:0c:0d}"
    : >>"$work/dnsmasq-$1.log"
    ip netns exec "$1" dnsmasq -k -C "$work/dnsmasq-$1.conf" >"$work/dnsmasq-$1.out" 2>&1 &
    echo $! >"$work/dnsmasq-$1.pid"
    disown $!
    sleep 0.5
    kill -0 "$(cat "$work/dnsmasq-$1.pid")" 2>/dev/null || { cat "$work/dnsmasq-$1.out" "$work/dnsmasq-$1.log"; fail "dnsmasq $1 died at start"; }
}
stop_dnsmasq() {
    local f=$work/dnsmasq-$1.pid
    if [[ -s $f ]]; then
        kill -TERM "$(cat "$f")" 2>/dev/null || true
        sleep 0.1
        kill -KILL "$(cat "$f")" 2>/dev/null || true
    fi
    rm -f "${f:?}"
}
dnsmasq_alive() { [[ -s $work/dnsmasq-$1.pid ]] && kill -0 "$(cat "$work/dnsmasq-$1.pid")" 2>/dev/null; }
# keepalived 2.3.x stays in FAULT for good when started while the base NIC link-local is still tentative: wait for DAD first
ll_ready() {
    local o
    o=$(ip netns exec "$1" ip -6 addr show dev $BASE scope link 2>/dev/null) || return 1
    [[ -n $o ]] || return 1
    [[ $o != *tentative* ]]
}
start_ka() {
    wait_for 15 ll_ready "$1" || fail "$1: link-local on $BASE still tentative or missing"
    ip netns exec "$1" keepalived -n -l -P -f "$work/ka-$1.conf" -p "$work/ka-$1.pid" -r "$work/ka-$1.vrrp" -b "$work/ka-$1.bfd" -c "$work/ka-$1.chk" >"$work/ka-$1.log" 2>&1 &
}
stop_ka() {
    local f
    for f in "$work/ka-$1.pid" "$work/ka-$1.vrrp"; do
        if [[ -s $f ]]; then kill -TERM "$(cat "$f")" 2>/dev/null || true; fi
    done
    sleep 0.3
    for f in "$work/ka-$1.pid" "$work/ka-$1.vrrp"; do
        if [[ -s $f ]]; then kill -KILL "$(cat "$f")" 2>/dev/null || true; fi
        rm -f "${f:?}"
    done
}
clean_member() {
    local m=$1 l
    N "$m" nft delete table inet dhcpdeaf 2>/dev/null || true
    for l in hav4_$VRID hav6_$VRID; do N "$m" ip link del $l 2>/dev/null || true; done
    ip -n "$m" link set $BASE up
}
# a member that comes back (after a kill, a hand-off, a pulled link) as STANDBY
reset_member() {
    local m=$1
    stop_ka "$m"
    clean_member "$m"
    start_ka "$m"
    wait_for 10 has_link "$m" hav4_$VRID || fail "$m: no hav4_$VRID after restart"
    sleep 0.6
    base_route_fix "$m"
}
# dnsmasq's unicast answer (to a RENEW addressed to the VIP) leaves by the kernel's route choice: with the connected route of the base
# NIC and of the vmac at the same metric it goes out of the BASE NIC with the member's own address and MAC. The product must make the
# vmac route win: the base NIC's connected route at a worse metric. SRCFIX=0 shows the unfixed behaviour.
base_route_fix() {
    if [[ ${SRCFIX:-1} == 1 ]]; then
        local own=10.77.0.2
        [[ $1 == b ]] && own=10.77.0.3
        N "$1" ip route replace 10.77.0.0/24 dev $BASE src $own metric 1000
        N "$1" ip route del 10.77.0.0/24 dev $BASE proto kernel scope link src $own 2>/dev/null || true
    fi
}

# ---- clients ----
CLIENT_PIDS=$work/client.pids
: >"$CLIENT_PIDS"
client_stop() {
    local p
    for p in $(cat "$CLIENT_PIDS" 2>/dev/null); do kill -TERM "$p" 2>/dev/null || true; done
    sleep 0.4
    for p in $(cat "$CLIENT_PIDS" 2>/dev/null); do kill -KILL "$p" 2>/dev/null || true; done
    : >"$CLIENT_PIDS"
    rm -rf "${work:?}/dhcpcd-run"
    N c ip addr flush dev $BASE 2>/dev/null || true
    N c ip link set $BASE down
    N c ip link set $BASE up
}
cat >"$work/udhcpc.script" <<'SH'
#!/bin/sh
echo "$(date +%s.%N) $1 $ip" >> "$UDHCPC_LOG"
case "$1" in
  deconfig) ip addr flush dev "$interface" ;;
  bound|renew) ip addr replace "$ip/${mask:-24}" dev "$interface" ;;
esac
exit 0
SH
chmod 755 "$work/udhcpc.script"
client_start() { # CLIENT FAM
    local c=$1 fam=$2 w=$work opt
    : >"$CLIENT_PIDS"
    case "$c-$fam" in
    dhcpcd-4 | dhcpcd-6)
        mkdir -p "$w/dhcpcd-run"
        cat >"$w/dhcpcd.conf" <<CONF
noipv4ll
noarp
nohook resolv.conf, ntp.conf, hostname
noipv6rs
duid
interface $BASE
ia_na 1
CONF
        opt=-4
        [[ $fam == 6 ]] && opt=-6
        ip netns exec c dhcpcd "$opt" -B -f "$w/dhcpcd.conf" -t 0 "$BASE" >"$w/client.log" 2>&1 &
        echo $! >>"$CLIENT_PIDS"
        ;;
    dhclient-4 | dhclient-6)
        cat >"$w/dhclient.conf" <<'CONF'
timeout 300;
retry 2;
CONF
        : >"$w/dhclient.leases"
        opt=-4
        [[ $fam == 6 ]] && opt="-6 -N"
        # shellcheck disable=SC2086
        ip netns exec c dhclient $opt -d -v -pf "$w/dhclient.pid" -lf "$w/dhclient.leases" -cf "$w/dhclient.conf" "$BASE" >"$w/client.log" 2>&1 &
        echo $! >>"$CLIENT_PIDS"
        ;;
    udhcpc-4)
        ip netns exec c env UDHCPC_LOG="$w/udhcpc.events" udhcpc -f -i $BASE -s "$w/udhcpc.script" -p "$w/udhcpc.pid" -t 5 -T 2 -A 5 >"$w/client.log" 2>&1 &
        echo $! >>"$CLIENT_PIDS"
        ;;
    *) fail "client $c on v$fam unsupported" ;;
    esac
}
client_addr() { # FAM
    local o
    if [[ $1 == 4 ]]; then
        o=$(N c ip -4 -o addr show dev $BASE scope global 2>/dev/null) || return 1
    else
        o=$(N c ip -6 -o addr show dev $BASE scope global 2>/dev/null) || return 1
    fi
    awk '{split($4,a,"/"); print a[1]; exit}' <<<"$o"
}
have_client_addr() { local a; a=$(client_addr "$FAM") || return 1; [[ -n $a ]]; }

# ---- the wire: live text feed for the trigger, a pcap for the numbers ----
LIVE_FILTER='udp and (port 67 or port 68 or port 546 or port 547)'
REQ_RE='IP 10\.77\.0\.1[0-9][0-9]\.68 > .*Request|dhcp6 (renew|rebind)'
REPLY_RE='BOOTP/DHCP, Reply|dhcp6 reply'
REBIND_RE='255\.255\.255\.255\.67: .*Request|dhcp6 rebind'
LAST_ACK=0
RT=0
PART=""
# a `read -t` that times out hands back the partial line: keep it and glue the rest on (a split line once made a bogus timestamp)
pump() { # REGEX TIMEOUT_S MIN_TS: consume the feed until a line matching REGEX with timestamp >= MIN_TS
    local re=$1 left=$2 min=${3:-0} line ts
    while :; do
        if read -r -t 1 -u 9 line; then
            line=$PART$line
            PART=""
            ts=${line%% *}
            [[ $ts =~ ^[0-9]{10}\.[0-9]+$ ]] || continue
            if [[ $line =~ $REPLY_RE ]]; then LAST_ACK=$ts; fi
            if [[ $line =~ $re ]]; then
                # epoch seconds have the same number of digits for years: a string compare is a numeric compare (no fork on the hot path)
                if [[ $ts > $min || $ts == "$min" ]]; then RT=$ts; return 0; fi
            fi
        else
            PART=$PART$line
            left=$((left - 1))
            ((left > 0)) || return 1
        fi
    done
}
drain() {
    local line ts
    while :; do
        if read -r -t 0.3 -u 9 line; then
            line=$PART$line
            PART=""
            ts=${line%% *}
            [[ $ts =~ ^[0-9]{10}\.[0-9]+$ ]] || continue
            if [[ $line =~ $REPLY_RE ]]; then LAST_ACK=$ts; fi
        else
            PART=$PART$line
            return 0
        fi
    done
}
sleep_until() { local d; d=$(awk -v t="$1" -v n="$(now)" 'BEGIN{d = t - n; if (d < 0) d = 0; printf "%.3f", d}'); sleep "$d"; }

mkfifo "$work/live"
exec 9<>"$work/live"
bgp ip netns exec c tcpdump -l --immediate-mode -tt -nn -i $BASE "$LIVE_FILTER" >&9 2>/dev/null
bgp ip netns exec c ip monitor address >"$work/addrmon" 2>&1

# ---- fault injection ----
FKA=""
FVR=""
FDN=""
prefire() { # OWNER: read the pids before the hot path
    FKA=$(cat "$work/ka-$1.pid")
    FVR=$(cat "$work/ka-$1.vrrp" 2>/dev/null || true)
    FDN=$(cat "$work/dnsmasq-$1.pid")
}
fire() { # FAULT OWNER
    local f=$1 o=$2
    case $f in
    planned) kill -TERM "$FKA" ;;
    kill)
        kill -KILL "$FKA" ${FVR:+"$FVR"} "$FDN"
        ip -n "$o" link set $BASE down
        ;;
    link) ip -n "$o" link set $BASE down ;;
    esac
}
deaf() { N "$1" nft -f - <<'NFT'
table inet dhcpdeaf {
    chain in {
        type filter hook input priority -10;
        udp dport { 67, 547 } drop
    }
}
NFT
}
# the trigger kinds, cycled by run number
TRIGGERS=(at at at atdrop atdrop atdrop sw:-1.0 sw:-0.6 sw:-0.4 sw:-0.25 sw:-0.15 sw:-0.05 sw:0.0 sw:0.05 sw:0.3 rb:-0.4 rb:-0.1 rb:0.1 rb:0.4 at)
# lease file sync, owner -> standby, on change (the product design): the standby is silent, so restarting its dnsmasq with the owner's file
# is invisible to the clients. dnsmasq rewrites its lease file in place on every ACK: copy, verify the source did not change meanwhile.
# REFRESH=1: the imported leases get their expiry pushed out by one lease time. A standby that missed the LAST renewal (the owner answered
# and died before the sync) holds an expiry of (last ACK + lease - T1): with T1 = lease/2 that is exactly when the next renewal comes, and
# DHCPv6 answers NoBinding for an expired binding (DHCPv4 is saved by --dhcp-authoritative).
LEASE_S=120
synced() { cmp -s "$work/lease-$1" "$work/lease-src-$2" && dnsmasq_alive "$2"; }
sync_once() { # OWNER STANDBY DUID REFRESH
    local o=$1 s=$2
    if synced "$o" "$s"; then return 0; fi
    cp "$work/lease-$o" "$work/lease-src-$s.tmp"
    if ! cmp -s "$work/lease-$o" "$work/lease-src-$s.tmp"; then return 0; fi
    stop_dnsmasq "$s"
    mv "$work/lease-src-$s.tmp" "$work/lease-src-$s"
    awk -v add="$(($4 * LEASE_S))" '$1 ~ /^[0-9]+$/ {$1 = $1 + add} {print}' "$work/lease-src-$s" >"$work/lease-$s"
    start_dnsmasq "$s" "${3:-0a:0b:0c:0d}"
}
sync_loop() { # DUID_OF_STANDBY REFRESH
    local o
    set +e
    while :; do
        if o=$(owner_of); then sync_once "$o" "$(other "$o")" "$1" "$2"; fi
        sleep 0.25
    done
}
if [[ -n ${TRIG_LIST:-} ]]; then IFS=, read -r -a TRIGGERS <<<"$TRIG_LIST"; fi
set_standby_state() { # VARIANT OWNER STANDBY ADDR
    local v=$1 o=$2 s=$3 addr=$4
    rm -f "$work/nonauth-$s"
    case $v in
    sync | syncraw | duid) ;;
    *) stop_dnsmasq "$s" ;;
    esac
    case $v in
    sync | syncraw | duid)
        wait_for 10 synced "$o" "$s" || fail "standby $s did not get the lease file of $o"
        ;;
    nosync)
        : >"$work/lease-$s"
        start_dnsmasq "$s"
        ;;
    diff)
        # the client's address leased to someone else
        echo "$(($(date +%s) + 3600)) 02:de:ad:00:00:01 ${addr:-10.77.0.100} other *" >"$work/lease-$s"
        start_dnsmasq "$s"
        ;;
    nonauth)
        # CONTROL: empty lease state and dnsmasq WITHOUT --dhcp-authoritative: it does not rebuild a lease it never saw
        : >"$work/lease-$s"
        : >"$work/nonauth-$s"
        start_dnsmasq "$s"
        ;;
    unbound) : >"$work/lease-$s" ;;
    *) fail "variant $v" ;;
    esac
}
# early_replies MEMBER LINES_AT_ARM TFIRE: answers the (then) standby logged in a whole second BEFORE the one of the fire: a standby that is not silent
early_replies() {
    local lim
    lim=$(printf '%(%H:%M:%S)T' "${3%.*}")
    tail -n +$(($2 + 1)) "$work/dnsmasq-$1.log" | awk -v lim="$lim" 'function sec(t, a) {split(t, a, ":"); return a[1] * 3600 + a[2] * 60 + a[3]}
        /DHCP(ACK|OFFER|NAK)|DHCPREPLY|DHCPADVERTISE/ {if (sec($3) < sec(lim)) n++} END {print n + 0}'
}
# count_msgs PCAP FAM T0 T1 -> "acks naks discovers requests" in the window (no tshark needed: tcpdump -vv text; v6: a reply carrying a
# status code other than success is a "nak", a Solicit is a "discover")
count_msgs() {
    local pcap=$1 fam=$2 t0=$3 t1=$4 rows
    rows=$(tcpdump -nn -tt -vv -r "$pcap" 2>/dev/null || true)
    awk -v fam="$fam" -v t0="$t0" -v t1="$t1" '
        function done_rec() {
            if (ts == "" || ts < t0 || ts > t1) return
            if (fam == 4) {
                if (typ == "ACK") a++; else if (typ == "NACK") n++; else if (typ == "Discover") d++; else if (typ == "Request") r++
            } else {
                if (typ == "reply") { if (bad) n++; else a++ } else if (typ == "solicit") d++
                else if (typ == "renew" || typ == "rebind" || typ == "request") r++
            }
        }
        /^[0-9]+\.[0-9]+ / { done_rec(); ts = $1 + 0; typ = ""; bad = 0 }
        fam == 4 && /DHCP-Message \(53\)/ { typ = $NF }
        fam == 6 && match($0, /dhcp6 [a-z]+/) { typ = substr($0, RSTART + 6, RLENGTH - 6) }
        fam == 6 && match($0, /status-code [A-Za-z]+/) { if (tolower(substr($0, RSTART + 12, RLENGTH - 12)) != "success") bad = 1 }
        END { done_rec(); printf "%d %d %d %d\n", a, n, d, r }' <<<"$rows"
}
summarize() { # TSV TAG
    awk -F'\t' -v tag="$2" 'NR > 1 && $15 == "miss" {miss++} NR > 1 && $15 != "miss" {n++; if ($15 == "pass") p++; if ($6 != "") {s += $6; if ($6 > m) m = $6; c++}} END {printf "SUMMARY %s: runs=%d pass=%d fail=%d bench_misses=%d fire_to_conf_mean=%.2fs max=%.2fs\n", tag, n, p, n - p, miss, (c ? s / c : 0), m}' "$1"
}
fail_count() { awk -F'\t' 'NR > 1 && $15 != "pass" && $15 != "miss" {p++} END {print p + 0}' "$1"; }

fresh_pair() {
    local m l
    # a fresh pair: a owns, b standby; leases wiped
    for m in a b; do
        stop_ka $m
        stop_dnsmasq $m
        clean_member $m
        : >"$work/lease-$m"
        : >"$work/dnsmasq-$m.log"
        N $m "$PAT" ha-identity prepare --base $BASE --vrid $VRID
    done
    write_member a 200 10.77.0.3 10.77.0.2
    write_member b 100 10.77.0.2 10.77.0.3
    for m in a b; do base_route_fix $m; done
    start_ka a
    wait_for 15 has_addr a 'inet 10.77.0.1/24' || { cat "$work/ka-a.log"; fail "a not MASTER"; }
    start_ka b
    wait_for 10 has_link b hav4_$VRID || fail "b: no hav4_$VRID"
    start_dnsmasq a
    start_dnsmasq b
    if [[ -n ${DEBUG:-} ]]; then for m in a b; do echo "dbg routes $m:"; N $m ip route show; N $m ip route get 10.77.0.100; done >&2; fi
}

# ---- one cell ----
RESULT_HDR="run\ttrigger\towner\tfire_to_req_s\treq_to_conf_s\tfire_to_conf_s\tacks\tnaks\tdiscovers\trequests\taddr_before\taddr_after\taddr_deleted\tstandby_early_replies\tverdict"
cell() { # CLIENT FAM FAULT VARIANT RUNS OUTDIR
    local client=$1 fam=$2 fault=$3 variant=$4 runs=$5 out=$6 run m
    FAM=$fam
    # dnsmasq sends T1/T2 of v4 as configured; for DHCPv6 it cannot be set: T1 = lease/2, T2 = lease*7/8 of the 2 min minimum lease
    local C_T1=$T1 C_T2=$T2
    if [[ $fam == 6 || $client == udhcpc ]]; then C_T1=60 C_T2=105; fi
    mkdir -p "$out"
    local tag="$client-$fam-$fault-$variant" res
    res=$out/$tag.tsv
    echo -e "$RESULT_HDR" >"$res"
    echo "=== cell $tag, $runs runs (T1=$C_T1 T2=$C_T2 advert=${ADVERT}ms)"
    fresh_pair
    client_stop
    ip netns exec c tcpdump -Z root --immediate-mode -i $BASE -U -w "$out/$tag.pcap" "$LIVE_FILTER" >/dev/null 2>&1 &
    local tdpid=$!
    echo $tdpid >>"$work/bg.pids"
    sleep 0.5
    client_start "$client" "$fam"
    wait_for 40 have_client_addr || { cat "$work/client.log"; fail "client $client has no v$fam address"; }
    echo "client bound: $(client_addr "$fam")"
    local syncpid=""
    if [[ $variant == sync ]]; then sync_loop 0a:0b:0c:0d 1 & syncpid=$!; disown $syncpid; fi
    if [[ $variant == syncraw ]]; then sync_loop 0a:0b:0c:0d 0 & syncpid=$!; disown $syncpid; fi
    if [[ $variant == duid ]]; then sync_loop 66:66:66:66 1 & syncpid=$!; disown $syncpid; fi
    LAST_ACK=0
    CAL=$C_T1
    CAL2=$C_T2
    # calibrate: how long after an ACK does THIS client really send its renewal request (dhcpcd: T1 minus up to a second)?
    pump "$REQ_RE" $((C_T1 + 20)) 0 || fail "calibration: no renewal request"
    pump "$REPLY_RE" 10 "$RT" || fail "calibration: no ACK"
    local cal_ack=$RT
    pump "$REQ_RE" $((C_T1 + 20)) "$cal_ack" || fail "calibration: no second renewal request"
    CAL=$(add "$RT" "-$cal_ack")
    CAL2=$(add "$CAL" "$C_T2" "-$C_T1")
    echo "calibrated: renewal $CAL s after the ACK (T1=$C_T1), rebind expected at $CAL2 s"
    local valid=0 attempts=0
    run=0
    while ((valid < runs && attempts < runs * 2 + 2)); do
        run=$((run + 1))
        attempts=$((attempts + 1))
        local trig=${TRIGGERS[$((valid % ${#TRIGGERS[@]}))]}
        local o s addr_before sb0 mon0 anchor tfire treq tconf
        o=$(owner_of) || fail "no owner"
        s=$(other "$o")
        drain
        addr_before=$(client_addr "$fam")
        sleep 1
        # the standby's lease state for this variant, taken from the owner's file after the last ACK (sync on change)
        set_standby_state "$variant" "$o" "$s" "$addr_before"
        sb0=$(wc -l <"$work/dnsmasq-$s.log")
        mon0=$(grep -c -i deleted "$work/addrmon" || true)
        # anchor: the last ACK; the next renewal request is at anchor+T1. Too close (or past)? take the next ACK as the anchor.
        drain
        drain
        anchor=$LAST_ACK
        if awk -v a="$anchor" -v t1="$C_T1" -v n="$EPOCHREALTIME" 'BEGIN{exit !(a == 0 || a + t1 - n < 2.0)}'; then
            pump "$REPLY_RE" $((C_T1 + 15)) "$(add "$EPOCHREALTIME" 0)" || fail "no ACK seen"
            anchor=$LAST_ACK
        fi
        treq=
        prefire "$o"
        case $trig in
        at)
            # only a request after we armed counts: under load an unread backlog holds old requests (a stale match fired the switch 6 s late)
            pump "$REQ_RE" $((C_T1 + 20)) "$(add "$EPOCHREALTIME" -0.05)" || fail "run $run: no renewal request seen"
            treq=$RT
            tfire=$EPOCHREALTIME
            fire "$fault" "$o"
            ;;
        atdrop)
            sleep_until "$(add "$anchor" "$(add "$CAL" -1.5)")"
            deaf "$o"
            pump "$REQ_RE" $((C_T1 + 20)) "$(add "$EPOCHREALTIME" -0.05)" || fail "run $run: no renewal request seen"
            treq=$RT
            tfire=$EPOCHREALTIME
            fire "$fault" "$o"
            ;;
        sw:*)
            sleep_until "$(add "$anchor" "$(add "$CAL" "${trig#sw:}")")"
            tfire=$EPOCHREALTIME
            fire "$fault" "$o"
            ;;
        rb:*)
            sleep_until "$(add "$anchor" "$(add "$CAL" -1.5)")"
            deaf "$o"
            sleep_until "$(add "$anchor" "$CAL2" "${trig#rb:}")"
            tfire=$EPOCHREALTIME
            fire "$fault" "$o"
            ;;
        esac
        # calibrate the client's real renewal delay (a client may renew a second before T1): from the scheduled request of this run
        if [[ -n $treq ]]; then
            if awk -v d="$(add "$treq" "-$anchor")" -v t="$C_T1" 'BEGIN{exit !(d > t * 0.7 && d < t + 2)}'; then CAL=$(add "$treq" "-$anchor"); fi
        fi
        if [[ -n ${DEBUG:-} ]]; then echo "dbg: cal=$CAL run=$run trig=$trig anchor=$anchor tfire=$tfire treq=$treq last_ack=$LAST_ACK" >&2; fi
        # confirmation: the first request at/after the fire (within 1 s before it), then the first reply after that request
        if [[ -z $treq ]]; then
            local want=$REQ_RE
            [[ $trig == rb:* ]] && want=$REBIND_RE
            if pump "$want" 40 "$(add "$tfire" -1.0)"; then treq=$RT; fi
            if [[ $trig == rb:* && -n $treq ]]; then
                if awk -v d="$(add "$treq" "-$anchor")" -v t="$CAL2" 'BEGIN{exit !(d > t - 3 && d < t + 3)}'; then CAL2=$(add "$treq" "-$anchor"); fi
            fi
        fi
        tconf=
        if [[ -n $treq ]]; then
            if pump "$REPLY_RE" 40 "$treq"; then tconf=$RT; fi
        fi
        sleep 2
        local t_end addr_after mon1 sb1 counts acks naks disc reqs f2r="" r2c="" f2c="" verdict=pass
        t_end=$(now)
        drain
        addr_after=$(client_addr "$fam" || true)
        mon1=$(grep -c -i deleted "$work/addrmon" || true)
        sb1=$(early_replies "$s" "$sb0" "$tfire")
        counts=$(count_msgs "$out/$tag.pcap" "$fam" "$(add "$tfire" -1.0)" "$t_end")
        read -r acks naks disc reqs <<<"$counts"
        if [[ -n $treq ]]; then f2r=$(add "$treq" "-$tfire"); fi
        if [[ -n $tconf ]]; then
            r2c=$(add "$tconf" "-$treq")
            f2c=$(add "$tconf" "-$tfire")
        else
            verdict="fail:no-confirm"
        fi
        # a switch scheduled from a mispredicted renewal time that saw no request at all in the window is a miss of the bench, not a result
        if [[ -z $treq ]]; then verdict=miss; fi
        if [[ $verdict != miss ]]; then
            [[ ${naks:-0} -gt 0 ]] && verdict="fail:nak"
            [[ ${disc:-0} -gt 0 ]] && verdict="fail:discover"
            [[ $addr_after != "$addr_before" ]] && verdict="fail:address"
            [[ $((mon1 - mon0)) -gt 0 ]] && verdict="fail:addr-deleted"
            valid=$((valid + 1))
        fi
        echo -e "$run\t$trig\t$o\t$f2r\t$r2c\t$f2c\t$acks\t$naks\t$disc\t$reqs\t$addr_before\t$addr_after\t$((mon1 - mon0))\t$sb1\t$verdict" | tee -a "$res"
        # back to a pair: the failed member returns as standby
        reset_member "$o"
        if [[ -z $syncpid ]] && ! dnsmasq_alive "$o"; then
            : >"$work/lease-$o"
            start_dnsmasq "$o"
        fi
        if [[ $verdict != pass ]]; then wait_for 30 have_client_addr || true; fi
    done
    if [[ -n $syncpid ]]; then kill "$syncpid" 2>/dev/null || true; fi
    kill "$tdpid" 2>/dev/null || true
    client_stop
    stop_dnsmasq a
    stop_dnsmasq b
    stop_ka a
    stop_ka b
    summarize "$res" "$tag"
}

# dup VARIANT OUTDIR: after a kill switch a SECOND client asks for an address while the pool has exactly one address, which the first client holds.
# A standby that has the owner's leases has nothing to offer; a standby with an empty lease file offers the first client's address again.
dupcell() {
    local variant=$1 out=$2 addrA addrB o s res
    DHCP_END=100
    mkdir -p "$out"
    res=$out/dup-$variant.tsv
    echo -e "variant\taddr_client_a\taddr_client_b\tverdict" >"$res"
    FAM=4
    echo "=== dup $variant (pool of one address)"
    fresh_pair
    client_stop
    local syncpid=""
    if [[ $variant == sync ]]; then sync_loop 0a:0b:0c:0d 1 & syncpid=$!; disown $syncpid; fi
    client_start dhcpcd 4
    wait_for 40 have_client_addr || fail "client has no address"
    addrA=$(client_addr 4)
    o=$(owner_of)
    s=$(other "$o")
    sleep 1
    set_standby_state "$variant" "$o" "$s" "$addrA"
    prefire "$o"
    fire kill "$o"
    wait_for 15 has_addr "$s" 'inet 10.77.0.1/24' || fail "no takeover"
    sleep 1
    ip -n d link set $BASE up
    addrB=$(ip netns exec d env UDHCPC_LOG="$work/udhcpc-d.events" timeout 15 udhcpc -f -n -q -i $BASE -s "$work/udhcpc.script" -t 3 -T 2 2>&1 | awk '/lease of/ {print $4}' || true)
    local verdict=pass
    if [[ -n $addrB && $addrB == "$addrA" ]]; then verdict="fail:duplicate-address"; fi
    echo -e "$variant\t$addrA\t${addrB:-none}\t$verdict" | tee -a "$res"
    if [[ -n $syncpid ]]; then kill "$syncpid" 2>/dev/null || true; fi
    client_stop
    stop_dnsmasq a
    stop_dnsmasq b
    stop_ka a
    stop_ka b
}

case $MODE in
cell)
    cell "$2" "$3" "$4" "$5" "$6" "$7"
    ;;
ci)
    out=${OUT:-$work/out}
    rc=0
    # "client fam fault variant runs expect": good = all runs pass, control = at least one run fails (a control that does not fail means
    # the bench cannot see the failure, which is itself a failure of the lane)
    specs=("dhcpcd 4 planned sync 3 good" "dhcpcd 4 kill sync 3 good" "dhcpcd 4 kill diff 2 control" "dhcpcd 4 kill nonauth 1 control" "dhcpcd 4 kill unbound 1 control")
    # DHCPv6 cannot shorten T1 (60 s in dnsmasq): a cell costs minutes, so it is opt-in (CI_V6=1)
    if [[ -n ${CI_V6:-} ]]; then specs+=("dhcpcd 6 kill sync 2 good" "dhcpcd 6 kill nosync 2 control"); fi
    for spec in "${specs[@]}"; do
        read -r c f fa v n e <<<"$spec"
        # a control must be deterministic: the owner must NOT answer the request that triggers the switch (atdrop), else the natural race
        # (old owner answers in microseconds, then dies) lets even a broken standby pass
        trig_saved=("${TRIGGERS[@]}")
        if [[ $e == control ]]; then TRIGGERS=(atdrop); fi
        cell "$c" "$f" "$fa" "$v" "$n" "$out"
        TRIGGERS=("${trig_saved[@]}")
        tsv=$out/$c-$f-$fa-$v.tsv
        if [[ $e == good ]]; then
            [[ $(fail_count "$tsv") -eq 0 ]] || { echo "FAIL: $spec: $(fail_count "$tsv") failing runs"; rc=1; }
        else
            [[ $(fail_count "$tsv") -ge 1 ]] || { echo "FAIL: control $spec did not fail: the test cannot see a failure"; rc=1; }
        fi
    done
    # a second client while the pool has one address: with the lease file synced it gets nothing; without, the first client's address again
    dupcell sync "$out"
    dupcell nosync "$out"
    [[ $(grep -c pass "$out/dup-sync.tsv") -eq 1 ]] || { echo "FAIL: dup sync: a duplicate address was handed out"; rc=1; }
    [[ $(grep -c duplicate "$out/dup-nosync.tsv") -eq 1 ]] || { echo "FAIL: dup nosync control did not hand out a duplicate: the test cannot see it"; rc=1; }
    if [[ $rc -eq 0 ]]; then echo "lane-g-ha-dhcp: ok"; fi
    exit $rc
    ;;
dup)
    dupcell "$2" "$3"
    ;;
*) fail "usage: $0 ci | dup VARIANT OUTDIR | cell CLIENT FAM FAULT VARIANT RUNS OUTDIR" ;;
esac
