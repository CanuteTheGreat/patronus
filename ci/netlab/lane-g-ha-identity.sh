#!/bin/bash
# Lane G, HA v2: what a real keepalived pair does around the shared identity (design-v2.md R7, R8, D4 and "a role change starts nothing").
#   1. a planned hand-off starts no daemon: the long-running processes of the standby keep their pids, the standby guard table keeps
#      its rules, and no ICMPv6 redirect reaches the client (D4)
#   2. R8, the standby forwards nothing: frames for the virtual MAC that reach the STANDBY (a learning bridge floods them when the
#      owner's port goes away) are dropped before routing. Control: without the guard the standby forwards them.
#   3. R7, keepalived dying alone: kill -9 of the owner's keepalived leaves the virtual MAC and the addresses on it (two owners of one
#      virtual MAC once the peer takes over). Control: without the supervisor they stay. With it they are gone within 2 s.
#   4. the standby is warm (design-v2.md 2.2.B): dnsmasq with the real DHCP configuration runs on BOTH members, only the owner answers
#      (the standby sends no DHCP frame), and the new owner answers a client at the switch (address continuity: lease sync).
# Real keepalived, real radvd, real kernel client, namespaces. The VM versions of 2 and 3 are in the bench (ci/habench).
set -euo pipefail
if [[ ${1:-} != inside ]]; then
    exec unshare --mount --net --pid --fork --mount-proc bash "$0" inside
fi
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
    rm -rf "${work:?}"
}
trap cleanup EXIT
PAT=${PATRONUS:-}
if [[ -z $PAT ]]; then
    for c in /t/patronus ./target/debug/patronus-cli ./patronus; do [[ -x $c ]] && PAT=$c && break; done
fi
[[ -x $PAT ]] || { echo "FAIL: no patronus binary (set PATRONUS)"; exit 1; }
mkdir -p /usr/local/bin
ln -sf "$(readlink -f "$PAT")" /usr/local/bin/patronus
for t in keepalived radvd tc ip nft tcpdump; do command -v $t >/dev/null || { echo "FAIL: $t missing"; exit 1; }; done

VRID=51
BASE=lan0
VMAC4=00:00:5e:00:01:33
VMAC6=00:00:5e:00:02:33
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok - $*"; }
wait_for() { local n=$(($1 * 10)); shift; for ((i = 0; i < n; i++)); do "$@" && return 0; sleep 0.1; done; return 1; }
N() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
bg() { "$@" & echo $! >>"${work:?}/bg.pids"; }
# The shipped units run `patronus ha-identity` as an unprivileged account with exactly CAP_NET_ADMIN, CAP_NET_RAW and CAP_KILL
# (PRIVILEGES.md). The lane runs prepare and the supervisor the same way, so a step that secretly needs root turns it red.
SVC_UID=65534
CAPS=net_admin,net_raw,kill
C=${CAPS//,/,+}
cat >"${work:?}/svc" <<EOS
#!/bin/sh
exec setpriv --reuid=$SVC_UID --regid=$SVC_UID --clear-groups --bounding-set=-all,+$C --inh-caps=-all,+$C --ambient-caps=+$C --no-new-privs -- "\$@"
EOS
chmod 755 "${work:?}/svc"
svc="$work/svc"
chown $SVC_UID:$SVC_UID /run/patronus
chmod 755 "$work"

ip link add name lanbr type bridge
ip link set lanbr up
for m in a b c f; do ip netns add $m; ip -n $m link set lo up; done
for m in a b c; do
    ip link add p-$m type veth peer name $BASE netns $m
    ip link set p-$m master lanbr up
    ip -n $m link set $BASE up
done
ip -n a addr add 10.77.0.2/24 dev $BASE
ip -n b addr add 10.77.0.3/24 dev $BASE
ip -n c addr add 10.77.0.50/24 dev $BASE
# a far side behind member b only (so a frame that b FORWARDS has somewhere to go)
ip link add far0 netns b type veth peer name f0 netns f
ip -n b link set far0 up
ip -n f link set f0 up
ip -n b addr add 10.99.0.1/24 dev far0
ip -n b addr add fd99::1/64 dev far0 nodad
ip -n f addr add 10.99.0.9/24 dev f0
ip -n f addr add fd99::9/64 dev f0 nodad
ip -n f route add 10.77.0.0/24 via 10.99.0.1
ip -n f -6 route add default via fd99::1
N f sysctl -qw net.ipv6.conf.all.accept_ra=0
N c sysctl -qw net.ipv6.conf.all.forwarding=0 net.ipv6.conf.$BASE.accept_ra=1 net.ipv6.conf.$BASE.accept_ra_defrtr=1 net.ipv6.conf.$BASE.accept_dad=0

write_member() { # MEMBER PRIORITY PEER OWN
    local m=$1
    "$PAT" ha-identity notify-script --vrid $VRID >"$work/notify-$m"
    chmod 755 "$work/notify-$m"
    "$PAT" ha-identity render --base $BASE --vrid $VRID --priority "$2" --advert-ms 100 --vip 10.77.0.1/24 --vip fd77::1/64 \
        --unicast-src "$4" --unicast-peer "$3" --router-id "m-$m" --no-preempt --notify-script "$work/notify-$m" >"$work/ka-$m.conf"
    cat >"$work/radvd-$m.conf" <<CONF
interface hav6_$VRID {
    AdvSendAdvert on; MinRtrAdvInterval 3; MaxRtrAdvInterval 4; AdvDefaultLifetime 1800;
    AdvRASrcAddress { fe80::1; };
    prefix fd77::/64 { AdvOnLink on; AdvAutonomous on; };
};
CONF
}
has_addr() { local o; o=$(N "$1" ip addr show 2>/dev/null) || return 1; grep -q "$2" <<<"$o"; }
has_link() { local o; o=$(N "$1" ip link show "$2" 2>/dev/null) || return 1; [[ -n $o ]]; }
no_link() { ! has_link "$@"; }
client_has_default() { local o; o=$(N c ip -6 route show default 2>/dev/null) || return 1; grep -q 'via fe80::1 ' <<<"$o"; }
owner_count() {
    local n=0 m
    for m in a b; do if has_addr $m 'inet 10.77.0.1/24'; then n=$((n + 1)); fi; done
    echo $n
}
# keepalived 2.3.4 (the CI image) enters FAULT for good when it starts while the only link-local is still tentative
ll_ready() { local o; o=$(N "$1" ip -6 addr show dev $BASE scope link 2>/dev/null) || return 1; [[ -n $o && $o != *tentative* ]]; }
start_member() { wait_for 10 ll_ready "$1" || fail "$1: no usable link-local on $BASE (DAD did not finish)"; PATRONUS_HA_STATE="$work/state-$1" N "$1" keepalived -n -l -P -f "$work/ka-$1.conf" -p "$work/ka-$1.pid" -r "$work/ka-$1.vrrp" -b "$work/ka-$1.bfd" -c "$work/ka-$1.chk" >"$work/ka-$1.log" 2>&1 & }
start_radvd() {
    wait_for 10 has_link "$1" hav6_$VRID || fail "$1: no hav6_$VRID"
    N "$1" radvd -n -u root -C "$work/radvd-$1.conf" -p "$work/radvd-$1.pid" >"$work/radvd-$1.log" 2>&1 &
}
guard_dump() {
    local o
    # the chain's rules (the counter changes by itself; the master set's elements are the one thing a role change moves)
    o=$(N "$1" nft list chain inet patronus_ha_guard pre 2>/dev/null) || return 0
    grep -v packets <<<"$o" | sha256sum | cut -d' ' -f1
}
kill_pidfile() { # SIGNAL FILE
    if [[ -s $2 ]]; then kill "-$1" "$(cat "$2")" 2>/dev/null || true; fi
}
stop_all() {
    local f m l
    for f in ka-a ka-b radvd-a radvd-b; do kill_pidfile TERM "${work:?}/$f.pid"; done
    sleep 1.5
    for f in ka-a ka-b radvd-a radvd-b; do kill_pidfile KILL "${work:?}/$f.pid"; rm -f "${work:?}/$f.pid"; done
    rm -f "${work:?}/ka-a.vrrp" "${work:?}/ka-b.vrrp"
    for m in a b; do
        for l in hav4_$VRID hav6_$VRID; do N $m ip link del $l 2>/dev/null || true; done
        N $m tc qdisc del dev $BASE clsact 2>/dev/null || true
        N $m nft delete table inet patronus_ha_guard 2>/dev/null || true
    done
    N c ip -6 route flush default 2>/dev/null || true
    N c ip neigh flush dev $BASE || true
    bridge fdb del $VMAC4 dev p-b master 2>/dev/null || true
    bridge fdb del $VMAC6 dev p-b master 2>/dev/null || true
    sleep 1
}
up_pair() {
    local m
    write_member a 200 10.77.0.3 10.77.0.2
    write_member b 100 10.77.0.2 10.77.0.3
    for m in a b; do N $m "$svc" "$PAT" ha-identity prepare --base $BASE --vrid $VRID; done
    start_member a
    wait_for 10 has_addr a 'inet 10.77.0.1/24' || { cat "$work/ka-a.log"; fail "a not MASTER"; }
    start_member b
    start_radvd a
    start_radvd b
    wait_for 15 client_has_default || fail "client has no default route via fe80::1"
}
pids() { # daemons of member $1 that must live through a role change
    cat "$work/ka-$1.pid" "$work/radvd-$1.pid"
    pgrep -P "$(cat "$work/ka-$1.pid")" 2>/dev/null || true
}

echo "=== 1. a planned hand-off starts nothing; no ICMPv6 redirect reaches the client"
up_pair
sleep 4
before_b=$(pids b | sort | tr '\n' ' ')
g_before=$(guard_dump b)
bg N c tcpdump -ni $BASE -l "icmp6 and ip6[40]==137" >"$work/redirects" 2>&1
bg N c ping -6 -c 60 -i 0.2 -q fd99::9 >"$work/ping6" 2>&1
sleep 1
kill -TERM "$(cat "$work/ka-a.pid")"
wait_for 10 has_addr b 'inet 10.77.0.1/24' || fail "b did not take over"
sleep 6
after_b=$(pids b | sort | tr '\n' ' ')
[[ $before_b == "$after_b" ]] || fail "member b's daemons changed at the hand-off: before [$before_b] after [$after_b]"
ok "b's keepalived, radvd and children kept their pids across the hand-off ($before_b)"
[[ $(guard_dump b) == "$g_before" ]] || fail "b's guard table changed at the hand-off (only its set element may)"
ok "b's guard chain unchanged; only the master set's elements moved"
log=$(cat /run/patronus/ha-v2-notify.log)
grep -q ' master ' <<<"$log" || fail "no master notify recorded"
ok "the notify script ran for MASTER"
# keepalived starts the script with umask 077; the unprivileged gate must still be able to read what it writes
gd=$(mktemp -d "$work/gatectl.XXXXXX"); chmod 755 "$gd"
# in a throwaway namespace of its own so the identity actions touch nothing of the members
ip netns add hv2-umask-$$ 2>/dev/null || true
( umask 077; PATRONUS_HA_GATE_CTL=$gd ip netns exec hv2-umask-$$ sh "$work/notify-b" master >/dev/null 2>&1 || true )
ip netns del hv2-umask-$$ 2>/dev/null || true
mode=$(stat -c %a "$gd/want" 2>/dev/null || echo missing)
[[ $mode == 644 ]] || fail "the gate's want file has mode $mode under keepalived's umask 077 (want 644)"
[[ $(cat "$gd/want") == 1 ]] || fail "the gate's want file does not say 1 for master"
ok "the notify script writes the gate's want file world-readable even under umask 077"
# a restarted identity unit starts as BACKUP: a stale want=1 from the previous life is cleared by `prepare` (bench idx 28 double owner)
ip netns add hv2-prep-$$ 2>/dev/null || true
ip netns exec hv2-prep-$$ ip link add pw0 type dummy 2>/dev/null || true
echo 1 >"$gd/want"
( PATRONUS_HA_GATE_CTL=$gd ip netns exec hv2-prep-$$ "$PAT" ha-identity prepare --base pw0 --vrid 77 >/dev/null 2>&1 || true )
ip netns del hv2-prep-$$ 2>/dev/null || true
[[ $(cat "$gd/want") == 0 ]] || fail "a restarted identity unit left want=$(cat "$gd/want") for the gate"
ok "prepare (identity unit start) closes the gate's want: no stale ownership from the previous life"
# the new owner WATCHES its WAN: it restarts the WAN client until the WAN has an address and a default route (bench idx 23, 28),
# also when the first restart does not help; it leaves a WAN that has an address alone; BACKUP stops the watcher
kb="$work/kickbin"; mkdir -p "$kb" /run/patronus
# the product picks its init backend by what booted the box (patronus_core::service): /run/openrc makes it OpenRC, whose `rc-service` is our fake
mkdir -p /run/openrc
cat >"$kb/rc-service" <<KSCR
#!/bin/sh
[ "\$1" = -e ] && exit 0
echo "rc-service \$*" >> "$work/kick-calls"
# a fake client that gets the lease only on its Nth start (kick-works-on; 0 = never)
n=\$(grep -c dhcpc "$work/kick-calls")
w=\$(cat "$work/kick-works-on" 2>/dev/null || echo 0)
[ "\$w" -gt 0 ] && [ "\$n" -ge "\$w" ] && touch "$work/kick-haveaddr"
exit 0
KSCR
cat >"$kb/ip" <<KSCR
#!/bin/sh
[ -f "$work/kick-haveaddr" ] && echo "3: wan0 inet 192.0.2.5/24 scope global wan0 default via 192.0.2.1"
exit 0
KSCR
printf '#!/bin/sh\nexec %s "$@"\n' "$(readlink -f "$PAT")" >"$kb/patronus"
chmod 755 "$kb/rc-service" "$kb/ip" "$kb/patronus"
printf 'wan=wan0\nnode=a\n' >"$work/kick-args"
echo 'mode=open open=1 epoch=1 opens=1 takeovers=0 conflicts=0 t=1' >"$gd/status"
kwpid="$work/kick-watch.pid"
run_kick() { # STATE
    ip netns add hv2-kick-$$ 2>/dev/null || true
    ( PATRONUS_HA_GATE_CTL=$gd PATRONUS_HA_GATE_ARGS="$work/kick-args" PATRONUS_HA_WAN_PID="$kwpid" PATRONUS_HA_WAN_SCALE_PCT=30 \
        ip netns exec hv2-kick-$$ env "PATH=$kb:$PATH" sh "$work/notify-b" "$1" >/dev/null 2>&1 || true )
    ip netns del hv2-kick-$$ 2>/dev/null || true
}
alive() { [[ -s $kwpid ]] && kill -0 "$(cat "$kwpid")" 2>/dev/null; }
rm -f "$work/kick-calls" "$work/kick-haveaddr" /run/patronus/ha-wan-handback
# 1. the first restart does not bring the lease, the second does: internet is back without outside help, within the limit
echo 2 >"$work/kick-works-on"
run_kick master
for _ in $(seq 1 120); do [[ -f $work/kick-haveaddr ]] && break; sleep 0.1; done
[[ -f $work/kick-haveaddr ]] || fail "the first WAN restart did not help and the watcher never tried again"
ncalls=$(grep -c dhcpc "$work/kick-calls")
[[ $ncalls -eq 2 ]] || fail "expected exactly 2 WAN client restarts, saw $ncalls: $(cat "$work/kick-calls")"
sleep 2
alive && fail "the WAN watcher is still running although the WAN is up"
grep -q "^wan=up" /run/patronus/ha-wan-status 2>/dev/null || grep -q "up" /run/patronus/ha-wan-status 2>/dev/null || fail "no 'up' status in /run/patronus/ha-wan-status: $(cat /run/patronus/ha-wan-status 2>&1)"
ok "MASTER, first WAN restart fails: it tries again by itself and the WAN is back (2 restarts, then the watcher ends)"
# 2. a WAN that has an address is left alone
rm -f "$work/kick-calls"; touch "$work/kick-haveaddr"
run_kick master; sleep 2
[[ ! -e $work/kick-calls ]] || fail "the WAN client was restarted although the WAN has an address"
ok "MASTER with a WAN address: the client is left alone"
# 3. no lease at all: it keeps trying (bounded back-off), says so in its status, and BACKUP stops it
rm -f "$work/kick-haveaddr" "$work/kick-calls"; echo 0 >"$work/kick-works-on"
run_kick master; sleep 8
n1=$(grep -c dhcpc "$work/kick-calls" || true)
[[ $n1 -ge 3 ]] || fail "without a lease the watcher stopped trying (only $n1 restarts in 8 s)"
alive || fail "the watcher is gone although the WAN has no lease"
grep -q "no-wan\|none\|down" /run/patronus/ha-wan-status 2>/dev/null || fail "no visible 'no WAN' status: $(cat /run/patronus/ha-wan-status 2>&1)"
ok "MASTER, no lease: it keeps restarting the client ($n1 in 8 s) and the status file says so ($(cat /run/patronus/ha-wan-status))"
run_kick backup; sleep 1
alive && fail "BACKUP did not stop the WAN watcher"
rm -f "$work/kick-calls"; sleep 4
[[ ! -e $work/kick-calls ]] || fail "a BACKUP member restarted its WAN client"
ok "BACKUP: the watcher is stopped and the client is left alone"
# the provider's modem binds ONE client MAC (bench series 69): a member only gets a lease with the shared MAC, so only the owner may
# carry it. Stand-in modem = dnsmasq that answers a single MAC; the member's client is busybox udhcpc.
SH_MAC=02:aa:bb:cc:dd:01; OWN_MAC=02:aa:bb:cc:dd:02
ip netns add hv2-mod-$$; ip netns add hv2-mem-$$
ip link add hv2mwan type veth peer name hv2mmod
ip link set hv2mwan netns hv2-mem-$$; ip link set hv2mmod netns hv2-mod-$$
ip netns exec hv2-mem-$$ ip link set dev hv2mwan address $OWN_MAC
ip netns exec hv2-mem-$$ ip link set hv2mwan up
ip netns exec hv2-mod-$$ ip addr add 192.0.2.1/24 dev hv2mmod; ip netns exec hv2-mod-$$ ip link set hv2mmod up
cat >"$work/modem.conf" <<MCONF
port=0
interface=hv2mmod
bind-interfaces
dhcp-range=192.0.2.50,192.0.2.60,1m
dhcp-host=$SH_MAC,192.0.2.50
dhcp-ignore=tag:!known
dhcp-leasefile=$work/modem.leases
pid-file=$work/modem.pid
MCONF
ip netns exec hv2-mod-$$ dnsmasq -k --conf-file="$work/modem.conf" >"$work/modem.log" 2>&1 &
modem_pid=$!
sleep 1
printf 'wan=hv2mwan\nshared_mac=%s\nown_mac=%s\n' $SH_MAC $OWN_MAC >"$work/mac-args"
lease() { ip netns exec hv2-mem-$$ udhcpc -i hv2mwan -n -q -t 3 -T 1 -s /bin/true >"$work/udhcpc-mac.log" 2>&1; }
wm() { ip netns exec hv2-mem-$$ "$PAT" ha-identity wan-mac --wan hv2mwan --shared $SH_MAC --own $OWN_MAC --state "$1"; }
mac_now() { ip netns exec hv2-mem-$$ cat /sys/class/net/hv2mwan/address; }
if lease; then fail "the modem gave a lease to a MAC it is not bound to (stand-in broken)"; fi
ok "control: restarting the client alone gets no lease with the member's own MAC (the modem binds one MAC)"
[[ $(wm master) == changed ]] || fail "MASTER did not take the shared MAC"
[[ $(mac_now) == $SH_MAC ]] || fail "the WAN port has $(mac_now), want the shared $SH_MAC"
ll=$(ip netns exec hv2-mem-$$ ip -6 addr show dev hv2mwan scope link)
grep -qF "fe80::aa:bbff:fecc:dd01" <<<"$ll" || fail "the link-local address did not follow the MAC change (want fe80::aa:bbff:fecc:dd01): $ll"
grep -qF "fe80::aa:bbff:fecc:dd02" <<<"$ll" && fail "the old link-local address of the own MAC is still there: $ll"
ok "the link-local address follows the MAC (the v6 client sources from the shared MAC's address)"
lease || { cat "$work/udhcpc-mac.log"; fail "the new owner got no lease from the one-MAC modem with the shared MAC"; }
ok "MASTER takes the shared MAC and the one-MAC modem gives it the lease"
[[ $(wm master) == unchanged ]] || fail "a MASTER that has the shared MAC changed it again"
[[ $(wm backup) == changed ]] || fail "BACKUP did not give the shared MAC back"
[[ $(mac_now) == $OWN_MAC ]] || fail "after BACKUP the port has $(mac_now), want its own $OWN_MAC"
[[ $(wm backup) == unchanged ]] || fail "BACKUP changed an own MAC"
if lease; then fail "the standby (own MAC) got a lease from the one-MAC modem"; fi
ok "BACKUP gives the shared MAC back: the shared MAC is only ever on the owner's port"
mb="$work/macbin"; mkdir -p "$mb"; cp "$kb/patronus" "$mb/patronus"
# the notify script drives it: MASTER = shared MAC, BACKUP = own MAC, and the client is started again after the change
ip netns exec hv2-mem-$$ ip link set dev hv2mwan address $OWN_MAC
( PATRONUS_HA_GATE_CTL=$gd PATRONUS_HA_GATE_ARGS="$work/mac-args" PATRONUS_HA_WAN_PID="$work/mac-watch.pid" \
    ip netns exec hv2-mem-$$ env "PATH=$mb:$PATH" sh "$work/notify-b" master >/dev/null 2>&1 || true )
[[ $(mac_now) == $SH_MAC ]] || fail "the notify script (MASTER) left the port with $(mac_now), want $SH_MAC"
( PATRONUS_HA_GATE_CTL=$gd PATRONUS_HA_GATE_ARGS="$work/mac-args" PATRONUS_HA_WAN_PID="$work/mac-watch.pid" \
    ip netns exec hv2-mem-$$ env "PATH=$mb:$PATH" sh "$work/notify-b" backup >/dev/null 2>&1 || true )
[[ $(mac_now) == $OWN_MAC ]] || fail "the notify script (BACKUP) left the port with $(mac_now), want $OWN_MAC"
ok "the notify script moves the WAN MAC with the role"
kill "$modem_pid" 2>/dev/null || true
ip netns del hv2-mem-$$ 2>/dev/null || true; ip netns del hv2-mod-$$ 2>/dev/null || true
sleep 3
red=$(grep -c "redirect" "$work/redirects" || true)
echo "ICMPv6 redirects seen by the client during the planned hand-off: $red"
[[ $red -eq 0 ]] || { cat "$work/redirects"; fail "ICMPv6 redirects reached the client ($red)"; }
ok "0 ICMPv6 redirects at the hand-off (D4)"
stop_all

echo "=== 2. R8: the standby never forwards"
up_pair
# pin the virtual MAC to the STANDBY's port: what a learning bridge does when the owner's port vanishes
bridge fdb replace $VMAC4 dev p-b master static
N c ip neigh replace 10.77.0.1 lladdr $VMAC4 dev $BASE nud permanent
N c ip route replace 10.99.0.0/24 via 10.77.0.1
# under load b can claim MASTER for a moment before a's first advert reaches it (VRRP's own behaviour); its notify script
# (which closes the guard again) runs a little after the address is gone. Start only when b has been closed for a second.
guard_closed() { local o; o=$(N "$1" nft list set inet patronus_ha_guard master 2>/dev/null) || return 1; [[ $o != *elements* ]]; }
wait_for 15 guard_closed b || fail "b's guard never closed (b stays MASTER?)"
sleep 1
guard_closed b || fail "b's guard opened again within a second"
if has_addr b 'inet 10.77.0.1/24'; then fail "b should be the standby here"; fi
if N c ping -c 3 -W 1 -q 10.99.0.9 >"$work/p-guard" 2>&1; then cat "$work/p-guard"; fail "standby b FORWARDED client traffic with the guard in place"; fi
drops=$(N b nft list table inet patronus_ha_guard | grep -o 'packets [0-9]*' | head -1 | cut -d' ' -f2)
[[ ${drops:-0} -ge 1 ]] || fail "the guard counted no drop (${drops:-none})"
ok "with the guard the standby dropped $drops frame(s) for the virtual MAC and forwarded none"
# ICMPv6 redirects at the house on Dec 26 ("fe80::1 to fe80::1"). Hypothesis tried first: a frame for the shared virtual MAC that
# reaches the STANDBY carries a packet for fe80::1, the kernel forwards it back out of the same device and sends a redirect. The
# lab REFUTED it: the standby's hav6 device has no link-local address and no fe80::/64 route, so a packet for fe80::1 is not
# routable there and the kernel sends no redirect, with the guard or without it. What this lane therefore proves is that the
# standby cannot be the source of such redirects; a redirect from the OWNER of fe80::1 is a different cause (not reproduced here).
count_redirects() { # NAME: pings fe80::1 from the client and counts ICMPv6 type 137 it receives
    : >"$work/redir-$1"
    N c tcpdump -ni $BASE -l "icmp6 and ip6[40]==137" >"$work/redir-$1" 2>&1 &
    local tp=$!
    sleep 1
    N c ping -6 -c 8 -i 0.25 -W 1 -q "fe80::1%$BASE" >/dev/null 2>&1 || true
    sleep 1
    kill "$tp" 2>/dev/null || true
    wait "$tp" 2>/dev/null || true
    grep -c "redirect" "$work/redir-$1" || true
}
# a router forwards IPv6 (the redirect is generated on the forwarding path); the lab member must do too
N b sysctl -qw net.ipv6.conf.all.forwarding=1
N b sysctl -qw net.ipv6.conf.default.forwarding=1
bridge fdb replace $VMAC6 dev p-b master static
N c ip -6 neigh replace fe80::1 lladdr $VMAC6 dev $BASE nud permanent
[[ -z $(N b ip -6 addr show dev hav6_$VRID scope link) ]] || fail "the standby's hav6_$VRID has a link-local address"
[[ -z $(N b ip -6 route show dev hav6_$VRID) ]] || fail "the standby's hav6_$VRID has an IPv6 route"
ok "the standby's hav6_$VRID has no link-local address and no route: a packet for fe80::1 cannot be forwarded there"
r_guard=$(count_redirects guard)
[[ ${r_guard:-0} -eq 0 ]] || { cat "$work/redir-guard"; fail "ICMPv6 redirects reached the client with the guard in place ($r_guard)"; }
ok "with the guard: 0 ICMPv6 redirects while the standby receives frames for the shared link-local"
# defense in depth: even without the guard table (what protects the v4 forwarding path above) the standby sends none
N b nft delete table inet patronus_ha_guard
r_ctl=$(count_redirects control)
[[ ${r_ctl:-0} -eq 0 ]] || { cat "$work/redir-control"; fail "the unguarded standby sent $r_ctl ICMPv6 redirect(s) for fe80::1"; }
ok "without the guard: still 0 redirects (the standby cannot send them for fe80::1); the cause of the house redirects is NOT this path"
N c ping -c 3 -W 1 -q 10.99.0.9 >"$work/p-ctl" 2>&1 || { cat "$work/p-ctl"; fail "control did not fire: the unguarded standby did not forward either, so the test proves nothing"; }
ok "control: without the guard the standby forwards IPv4 (the v4 half of the guard is real)"
stop_all

echo "=== 3. R7: keepalived dying alone"
kill_both() { # both keepalived processes of a (the OOM killer, a service manager's SIGKILL of the control group): pids first, the files go
    local m v
    m=$(cat "$work/ka-a.pid")
    v=$(cat "$work/ka-a.vrrp")
    # stop both first: a SIGKILLed parent lets the child see its death and clean up before our second kill lands
    # (2 of 20 runs in the CI image saw one owner); a stopped process cannot, and SIGKILL still works on it
    kill -STOP "$m" "$v"
    kill -KILL "$m" "$v"
}
up_pair
# control: no supervisor
kill_both
sleep 3
has_link a hav4_$VRID || fail "control: expected the virtual interface to stay after kill -9 of both processes (E1's observation); it did not, so the test proves nothing"
wait_for 10 has_addr b 'inet 10.77.0.1/24' || fail "control: b did not take over"
[[ $(owner_count) -eq 2 ]] || fail "control: expected two owners of 10.77.0.1 (the dead member's leftovers and b), got $(owner_count)"
ok "control: after kill -9 of keepalived on the owner its virtual interface and address stay: 2 owners of 10.77.0.1 (the bug is real)"
stop_all
up_pair
bg N a "$svc" "$PAT" ha-identity supervise --vrid $VRID --pid "$work/ka-a.pid" --vrrp-pid "$work/ka-a.vrrp"
sleep 1
kill_both
wait_for 2 no_link a hav4_$VRID || fail "the supervisor did not remove a's virtual interface within 2 s of the death"
ok "the supervisor removed the dead keepalived's virtual interfaces"
wait_for 10 has_addr b 'inet 10.77.0.1/24' || fail "b did not take over"
sleep 1
[[ $(owner_count) -eq 1 ]] || fail "owners of 10.77.0.1: $(owner_count)"
ok "exactly one owner of the shared address after keepalived died alone"
stop_all

echo "=== 4. the standby is warm: DHCP runs on both members with the real configuration, only the owner answers, the new owner answers at the switch"
# What the product renders for a NIC with an identity (lan.rs render_dnsmasq): clients are served on the identity device, the NIC itself gets
# no-dhcp-interface (the standby must not answer from its own address); DHCP options and dhcp-authoritative as dhcp.rs renders them.
write_dnsmasq() { # MEMBER [authoritative|plain] [nic-serves|nic-silent]
    local m=$1 auth=${2:-authoritative} nic=${3:-nic-silent}
    {
        echo "bind-dynamic"
        echo "interface=hav4_$VRID"
        echo "interface=$BASE"
        [[ $nic == nic-silent ]] && echo "no-dhcp-interface=$BASE"
        echo "port=0"
        echo "user=root"
        echo "group=root"
        [[ $auth == authoritative ]] && echo "dhcp-authoritative"
        echo "dhcp-range=set:p1,10.77.0.100,10.77.0.150,255.255.255.0,120"
        echo "dhcp-option=tag:p1,option:router,10.77.0.1"
        echo "dhcp-leasefile=$work/leases-$m"
        [[ ${SYNC:-0} == 1 ]] && echo "dhcp-hostsdir=$work/hosts-$m"
        echo "pid-file=$work/dm-$m.pid"
    } >"$work/dm-$m.conf"
}
start_dnsmasq() {
    rm -f "${work:?}/leases-$1"
    if [[ ${SYNC:-0} == 1 ]]; then
        # the sync unit as shipped: its own unprivileged account, no capability at all, no new privileges
        rm -rf "${work:?}/hosts-$1" "${work:?}/recv-$1"
        mkdir -p "$work/hosts-$1" "$work/recv-$1"
        : >"$work/leases-$1"
        chmod 644 "$work/leases-$1"
        chown -R $SVC_UID:$SVC_UID "$work/hosts-$1" "$work/recv-$1"
        # Both members share this one file. start_dnsmasq a launches its ha-link, which reads the file at once; start_dnsmasq b then
        # rewrote it with ">", which empties it for a moment, and ha-link a could read it in that moment: "ha-link: secret_file is
        # empty", and the lease never reached the standby (run 66222). Write a complete file and rename it into place (atomic), so a
        # reader sees either the old or the new content, never an empty file.
        printf 'lanlinksecret\n' >"$work/link.secret.new"
        chmod 644 "$work/link.secret.new"
        mv -f "$work/link.secret.new" "$work/link.secret"
        local own peer
        if [[ $1 == a ]]; then own=10.77.0.2 peer=10.77.0.3; else own=10.77.0.3 peer=10.77.0.2; fi
        cat >"$work/link-$1.args" <<ARGS
listen=$own:7003
peer=$peer:7003
secret_file=$work/link.secret
leases=$work/leases-$1
hosts_dir=$work/hosts-$1
recv=$work/recv-$1
state=$work/state-$1
ARGS
        N "$1" setpriv --reuid=$SVC_UID --regid=$SVC_UID --clear-groups --bounding-set=-all --inh-caps=-all --no-new-privs -- \
            "$PAT" ha-link "@$work/link-$1.args" >"$work/link-$1.log" 2>&1 &
        echo $! >"$work/link-$1.spid"
    fi
    N "$1" dnsmasq -k --conf-file="$work/dm-$1.conf" >"$work/dm-$1.log" 2>&1 &
    echo $! >"$work/dm-$1.spid"
}
stop_dnsmasq() { for m in a b; do if [[ -s $work/link-$m.spid ]]; then kill "$(cat "$work/link-$m.spid")" 2>/dev/null || true; fi; rm -f "${work:?}/link-$m.spid";  if [[ -s $work/dm-$m.spid ]]; then kill "$(cat "$work/dm-$m.spid")" 2>/dev/null || true; fi; rm -f "${work:?}/dm-$m.spid"; done; }
cat >"$work/udhcpc.sh" <<'SCR'
#!/bin/sh
# busybox/udhcpc script: record every event, apply the address like a real client
echo "$(date +%s.%N) $1 ${ip:-none} server=${serverid:-none}" >> "$EVENTS"
case "$1" in
  bound|renew) ip addr flush dev "$interface" scope global 2>/dev/null; ip addr add "$ip/${mask:-24}" dev "$interface" ;;
  deconfig) ip addr flush dev "$interface" scope global 2>/dev/null ;;
esac
SCR
chmod 755 "$work/udhcpc.sh"
probe_second_client() {
    # What the lease database is FOR: a SECOND client (other MAC) asks the new owner for the first client's address. A new owner that
    # does not know the lease hands it out again (two clients, one address); one that got the lease copy keeps it reserved.
    # (An authoritative dnsmasq ACKs the first client's own renewal either way, so that is not what tells the two apart.)
    N c sysctl -qw net.ipv4.icmp_echo_ignore_all=1   # dnsmasq pings an address before it offers it
    ip netns add d 2>/dev/null || true
    ip -n d link set lo up
    ip link add p-d type veth peer name $BASE netns d
    ip link set p-d master lanbr up
    ip -n d link set $BASE up
    cat >"$work/udhcpc-d.sh" <<'SCR'
#!/bin/sh
case "$1" in bound|renew) echo "$ip" > "$PROBE" ;; esac
SCR
    chmod 755 "$work/udhcpc-d.sh"
    rm -f "$work/probe-$label"
    PROBE="$work/probe-$label" N d udhcpc -i $BASE -n -q -t 3 -T 2 -r "$got" -s "$work/udhcpc-d.sh" >"$work/probe-d-$label.log" 2>&1 || true
    echo "$label: a second client asking the new owner for $got ended with: $(cat "$work/probe-$label" 2>/dev/null || echo nothing)"
    ip link del p-d 2>/dev/null || true
    ip netns del d 2>/dev/null || true
    N c sysctl -qw net.ipv4.icmp_echo_ignore_all=0
}
ev_bound() { local l; l=$(awk '{l=$2} END{print l}' "$1"); [[ $l == bound || $l == renew ]]; }
run_case() { # LABEL AUTH-MODE
    local label=$1 auth=$2 ev="$work/events-$1"
    : >"$ev"
    rm -f "${work:?}/state-a" "${work:?}/state-b"
    write_dnsmasq a "$auth"
    write_dnsmasq b "$auth"
    up_pair
    start_dnsmasq a
    start_dnsmasq b
    wait_for 10 has_addr a 'inet 10.77.0.1/24' || fail "$label: a lost the identity"
    sleep 2
    : >"$work/cap-a"
    : >"$work/cap-b"
    bg N a tcpdump -ni $BASE -l -Q out "udp and src port 67" >"$work/cap-a" 2>&1
    bg N b tcpdump -ni $BASE -l -Q out "udp and src port 67" >"$work/cap-b" 2>&1
    sleep 1
    EVENTS=$ev bg N c udhcpc -i $BASE -f -s "$work/udhcpc.sh" -t 5 -T 2
    wait_for 15 grep -q ' bound ' "$ev" || { cat "$work/dm-a.log"; fail "$label: the client got no lease from the owner"; }
    got=$(awk '$2=="bound"{print $3; exit}' "$ev")
    ok "$label: the client got $got from the owner"
    sleep 1
    local nb
    nb=$(grep -c 'BOOTP' "$work/cap-b" || true)
    [[ $nb -eq 0 ]] || { cat "$work/cap-b"; fail "$label: the standby answered DHCP ($nb frames)"; }
    ok "$label: the standby sent no DHCP frame while the owner served the client"
    if [[ ${SYNC:-0} == 1 ]]; then
        local mac
        mac=$(N c cat /sys/class/net/$BASE/address)
        wait_for 20 grep -qi "$mac,$got" "$work/hosts-b/synced" || { cat "$work/link-a.log" "$work/link-b.log"; ls -l "$work/hosts-b"; fail "$label: the lease of $mac ($got) never reached the standby's reservations"; }
        ok "$label: the owner's lease reached the standby as a reservation ($mac,$got)"
    fi
    # the switch, with the client forced to renew (SIGUSR1) every 150 ms across it
    cpid=$(pgrep -f 'udhcpc -i lan0' | head -1)
    if [[ ${QUIET:-0} == 1 ]]; then
        # a client that holds a valid lease and says nothing during the switch (it renews at half the lease time, not now): SIGKILL, no release
        kill -KILL "$cpid" 2>/dev/null || true
        kill -TERM "$(cat "$work/ka-a.pid")"
        wait_for 5 has_addr b 'inet 10.77.0.1/24' || fail "$label: b did not take over"
    else
        kill -TERM "$(cat "$work/ka-a.pid")"
        for _ in $(seq 1 40); do kill -USR1 "$cpid" 2>/dev/null || true; sleep 0.15; done
        wait_for 5 has_addr b 'inet 10.77.0.1/24' || fail "$label: b did not take over"
    fi
    # The last USR1 renewal can leave the client mid-restart (deconfig, then discover/select, then bound a second or two later):
    # judge the end state after it settled, not the instant the signal loop ended. Still asserted below (a client that never binds fails).
    [[ ${QUIET:-0} == 1 ]] || wait_for 20 ev_bound "$ev" || true
    nb=$(grep -c 'BOOTP' "$work/cap-b" || true)
    echo "$label: events after the switch:"; cat "$ev"
    echo "$label: standby-turned-owner answered $nb DHCP frame(s)"
    [[ ${QUIET:-0} == 1 ]] && probe_second_client
    stop_dnsmasq
    stop_all
    echo "$nb" >"$work/nb-$label"
}
run_case product authoritative
# What a renewal at the switch does WITHOUT lease sync (slice 3 adds it): the new owner knows no lease, so the client's unicast
# renewal gets no ACK and it starts over. Measured here (the events above), asserted: the client is bound again at the end, and the
# new owner answered it. That the address survives the switch is asserted by the lease-sync lane, not here.
last_event() { awk '{l=$2} END{print l}' "$work/events-$1"; }
nb=$(cat "$work/nb-product")
[[ $nb -ge 1 ]] || fail "the new owner answered no DHCP frame at all after the switch"
case $(last_event product) in bound | renew) ok "after the switch the new owner answered the client ($nb frames) and the client ended bound" ;; *) fail "the client ended unbound after the switch: $(last_event product)" ;; esac
first=$(awk '$2=="bound"{print $3; exit}' "$work/events-product")
dec=$(awk '$2=="bound"{b=1} b&&$2=="deconfig"{n++} END{print n+0}' "$work/events-product")
echo "NOTE: renewals across the switch lost the lease $dec time(s) (no lease sync in this run); address before: $first, after: $(awk '$2=="bound"||$2=="renew"{ip=$3} END{print ip}' "$work/events-product")"
# the same switch WITH the sync link: the first client keeps its address and the new owner does not give it to a second client
SYNC=1 run_case synced authoritative
nbs=$(cat "$work/nb-synced")
[[ $nbs -ge 1 ]] || fail "synced: the new owner answered no DHCP frame after the switch"
dec_s=$(awk '$2=="bound"{b=1} b&&$2=="deconfig"{n++} END{print n+0}' "$work/events-synced")
first_s=$(awk '$2=="bound"{print $3; exit}' "$work/events-synced")
last_s=$(awk '$2=="bound"||$2=="renew"{ip=$3} END{print ip}' "$work/events-synced")
echo "synced: lease lost $dec_s time(s) at the switch; address $first_s -> $last_s"
[[ $dec_s -eq 0 ]] || { cat "$work/events-synced"; fail "synced: the client lost its lease $dec_s time(s) across the switch"; }
[[ $first_s == "$last_s" ]] || fail "synced: the address changed across the switch ($first_s -> $last_s)"
case $(last_event synced) in bound | renew) ok "with lease sync the client kept $first_s across the switch (0 lease losses)" ;; *) fail "synced: the client ended unbound" ;; esac
# the second client's question, with the first client silent across the switch (what a lease copy is for)
QUIET=1 run_case product-quiet authoritative
SYNC=1 QUIET=1 run_case synced-quiet authoritative
firstq=$(awk '$2=="bound"{print $3; exit}' "$work/events-product-quiet")
firstsq=$(awk '$2=="bound"{print $3; exit}' "$work/events-synced-quiet")
probe_p=$(cat "$work/probe-product-quiet" 2>/dev/null || true)
probe_s=$(cat "$work/probe-synced-quiet" 2>/dev/null || true)
[[ $probe_p == "$firstq" ]] || fail "control: without lease sync the new owner did not hand $firstq to a second client (got '${probe_p:-nothing}'), so the sync result proves nothing"
ok "control: without lease sync the new owner gave $firstq to a SECOND client while the first still holds it (two clients, one address)"
[[ $probe_s != "$firstsq" ]] || fail "synced: the new owner gave $firstsq to a second client although the lease was copied"
ok "with lease sync the new owner kept $firstsq reserved for its client (a second client got '${probe_s:-nothing}')"
echo "PASS lane-g-ha-identity"
