#!/bin/bash
# R7 / R8 of design-v2.md on two REAL VMs (Debian 12 cloud image + its keepalived 2.2.7, our patronus-cli binary installed on top as an update).
# Runs INSIDE the pvr-lab container on rw-man-02 after `lab.sh up`. Ports the assertions of ci/netlab/lane-g-ha-identity.sh scenarios 2 and 3.
#   usage: r7r8.sh install | r8 N | r7 N
# Every claim has a control that must show the bad behaviour; a control that does not fire fails the run (nothing passes vacuously).
set -uo pipefail
W=${W:-/w}; R=$W/run; KEY=$R/key
SSHO="-i $KEY -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o BatchMode=yes"
port() { case $1 in a) echo 2201;; b) echo 2202;; esac; }
V() { local v=$1; shift; ssh $SSHO -p "$(port $v)" root@127.0.0.1 "$@"; }
VRID=51; BASE=lan0; VMAC4=00:00:5e:00:01:33
fails=0
say() { echo "[$(date +%T)] $*"; }
ok() { say "ok   - $*"; }
bad() { say "FAIL - $*"; fails=$((fails + 1)); }
wait_v() { local n=$(($1 * 10)) v=$2; shift 2; local i; for ((i = 0; i < n; i++)); do V "$v" "$@" >/dev/null 2>&1 && return 0; sleep 0.1; done; return 1; }
has_vip() { V "$1" "ip -4 addr show | grep -q 'inet 10.77.0.1/24'"; }
owners() { local n=0 m; for m in a b; do has_vip $m && n=$((n + 1)); done; echo $n; }

install_update() { # what a user does for an update: put the new binary and unit in place
    local v
    for v in a b; do
        scp $SSHO -P "$(port $v)" /w/patronus-cli root@127.0.0.1:/usr/bin/patronus >/dev/null
        scp $SSHO -P "$(port $v)" /w/patronus-ha-identity.service root@127.0.0.1:/etc/systemd/system/patronus-ha-identity.service >/dev/null
        V $v 'chmod 755 /usr/bin/patronus; mkdir -p /etc/patronus /usr/libexec/patronus /etc/keepalived; printf "# Managed by Patronus (HA v2). Do not edit.\nbase=lan0\nvrid=51\n" > /etc/patronus/ha-identity.conf
              ip link set lan0 up; sysctl -qw net.ipv4.ip_forward=1; systemctl daemon-reload; patronus --version | head -1; keepalived --version 2>&1 | head -1'
    done
    V a 'ip addr replace 10.77.0.2/24 dev lan0'
    V b 'ip addr replace 10.77.0.3/24 dev lan0; ip link set far0 up; ip addr replace 10.99.0.1/24 dev far0'
}
write_member() { # MEMBER PRIORITY PEER OWN
    local m=$1
    V "$m" "patronus ha-identity notify-script --vrid $VRID > /usr/libexec/patronus/ha-v2-notify; chmod 755 /usr/libexec/patronus/ha-v2-notify
        patronus ha-identity render --base $BASE --vrid $VRID --priority $2 --advert-ms 100 --vip 10.77.0.1/24 --vip fd77::1/64 --unicast-src $4 --unicast-peer $3 --router-id m-$m --no-preempt --notify-script /usr/libexec/patronus/ha-v2-notify > /etc/keepalived/keepalived.conf"
}
stop_all() {
    local m
    for m in a b; do
        V $m 'systemctl stop patronus-ha-identity 2>/dev/null; systemctl kill -s KILL keepalived 2>/dev/null; systemctl stop keepalived 2>/dev/null; systemctl reset-failed 2>/dev/null
              pkill -KILL -x keepalived 2>/dev/null; ip link del hav4_51 2>/dev/null; ip link del hav6_51 2>/dev/null
              tc qdisc del dev lan0 clsact 2>/dev/null; nft delete table inet patronus_ha_guard 2>/dev/null; rm -f /run/keepalived.pid /run/keepalived_vrrp.pid /run/vrrp.pid /run/patronus/ha-v2-notify.log; true' >/dev/null 2>&1
    done
    bridge fdb del $VMAC4 dev tb_lan master 2>/dev/null || true
    ip netns exec c ip neigh flush dev lan0 2>/dev/null || true
    ip netns exec c ip route flush 10.99.0.0/24 2>/dev/null || true
    sleep 1
}
up_pair() { # MODE: unit (supervisor unit, keepalived told to write the VRRP pid file where the unit reads it) | stock (same unit, keepalived defaults) | prep (prepare only, no supervisor: the control)
    local mode=$1 m
    VRRPPID=/run/vrrp.pid
    for m in a b; do
        if [[ $mode == unit ]]; then V $m 'printf "DAEMON_ARGS=\"-r /run/keepalived_vrrp.pid\"\n" > /etc/default/keepalived'; VRRPPID=/run/keepalived_vrrp.pid
        else V $m 'printf "DAEMON_ARGS=\"\"\n" > /etc/default/keepalived'; fi
    done
    write_member a 200 10.77.0.3 10.77.0.2 || return 1
    write_member b 100 10.77.0.2 10.77.0.3 || return 1
    for m in a b; do
        if [[ $mode != prep ]]; then V $m 'systemctl start patronus-ha-identity' || return 1
        else V $m "patronus ha-identity prepare --base $BASE --vrid $VRID" || return 1; fi
    done
    V a 'systemctl start keepalived' || { V a 'journalctl -u keepalived --no-pager | tail -20'; return 1; }
    wait_v 10 a "ip -4 addr show | grep -q 'inet 10.77.0.1/24'" || { V a 'journalctl -u keepalived --no-pager | tail -20'; bad "a not MASTER"; return 1; }
    V b 'systemctl start keepalived' || return 1
    sleep 2
    return 0
}

run_r8() {
    local i=$1 d p1 p2 out
    say "--- R8 run $i"
    stop_all; up_pair unit || { bad "run $i: pair did not come up"; return; }
    has_vip b && { bad "run $i: b should be the standby"; return; }
    V b 'ip link show hav4_51 >/dev/null' || { bad "run $i: standby has no hav4_51 (the case under test)"; return; }
    bridge fdb replace $VMAC4 dev tb_lan master static
    ip netns exec c ip neigh replace 10.77.0.1 lladdr $VMAC4 dev lan0 nud permanent
    ip netns exec c ip route replace 10.99.0.0/24 via 10.77.0.1
    # the nft table the claim is about
    V b 'nft -j list chain inet patronus_ha_guard pre' | grep -q '"hook": "prerouting", "prio": -310' && ok "run $i: guard chain is prerouting prio -310 on the VM" || bad "run $i: guard chain missing/wrong"
    # capture on the far side: nothing may leave b toward the far side
    ip netns exec f tcpdump -ni f0 -l -c 1 icmp >$R/far.cap 2>&1 &
    local cap=$!
    if ip netns exec c ping -c 4 -i 0.3 -W 1 -q 10.99.0.9 >$R/ping-guard 2>&1; then bad "run $i: standby FORWARDED with the guard in place"; cat $R/ping-guard; fi
    sleep 0.5
    d=$(V b "nft list table inet patronus_ha_guard" | grep -o 'packets [0-9]*' | head -1 | cut -d' ' -f2)
    if [[ ${d:-0} -ge 1 ]] && ! grep -q ICMP $R/far.cap 2>/dev/null; then ok "run $i: standby dropped $d frame(s) for the vMAC, far side saw 0 packets"; else bad "run $i: guard counter ${d:-none}, far capture: $(cat $R/far.cap)"; fi
    kill $cap 2>/dev/null; wait $cap 2>/dev/null
    # the guard opens for the owner: stop a (planned), b becomes MASTER, same path now works
    V a 'systemctl stop keepalived'
    wait_v 10 b "ip -4 addr show | grep -q 'inet 10.77.0.1/24'" || { bad "run $i: b did not take over"; return; }
    sleep 1
    if ip netns exec c ping -c 3 -i 0.3 -W 1 -q 10.99.0.9 >$R/ping-open 2>&1; then ok "run $i: once b is MASTER the same path forwards (guard is role-dependent, not a blanket drop)"; else bad "run $i: MASTER b does not forward"; cat $R/ping-open; fi
    # CONTROL: fresh pair, guard table removed from the standby: it forwards
    stop_all; up_pair unit || { bad "run $i: control pair did not come up"; return; }
    bridge fdb replace $VMAC4 dev tb_lan master static
    ip netns exec c ip neigh replace 10.77.0.1 lladdr $VMAC4 dev lan0 nud permanent
    ip netns exec c ip route replace 10.99.0.0/24 via 10.77.0.1
    has_vip b && { bad "run $i: control: b should be the standby"; return; }
    V b 'nft delete table inet patronus_ha_guard'
    if ip netns exec c ping -c 3 -i 0.3 -W 1 -q 10.99.0.9 >$R/ping-ctl 2>&1; then ok "run $i: CONTROL fired: without the guard the standby forwards ($(grep -o '[0-9]* received' $R/ping-ctl))"; else bad "run $i: CONTROL did not fire (unguarded standby did not forward): the test proves nothing"; cat $R/ping-ctl; fi
}

VRRPPID=/run/vrrp.pid
kill_both_a() { # one ssh: read both pids, SIGKILL both in one call, then poll for the vmac links to vanish; prints "elapsed_ms|gone|pids"
    V a "VP=$VRRPPID ORD=${1:-vm} bash -s" <<'EOS'
m=$(cat /run/keepalived.pid); v=$(cat $VP); s=$(date +%s%N); if [ $ORD = vm ]; then kill -KILL $v $m; else kill -KILL $m $v; fi
g=0; for i in $(seq 150); do if [ ! -e /sys/class/net/hav4_51 ] && [ ! -e /sys/class/net/hav6_51 ]; then g=1; break; fi; sleep 0.02; done
e=$(date +%s%N); echo "$(( (e - s) / 1000000 ))|$g|m=$m v=$v"
EOS
}
run_r7() {
    local i=$1 r ms gone o
    say "--- R7 run $i"
    # CONTROL: prepare only, no supervisor
    stop_all; up_pair prep || { bad "run $i: control pair did not come up"; return; }
    V a "test -s /run/keepalived.pid && test -s $VRRPPID" || { bad "run $i: pid files not where the supervisor reads them"; return; }
    r=$(kill_both_a); ms=${r%%|*}
    V a 'pgrep -x keepalived' >/dev/null && { bad "run $i: keepalived survived kill -9 of both"; return; }
    sleep 3
    if V a 'ip link show hav4_51 >/dev/null 2>&1 && ip -4 addr show | grep -q "inet 10.77.0.1/24"'; then
        wait_v 10 b "ip -4 addr show | grep -q 'inet 10.77.0.1/24'" || { bad "run $i: control: b did not take over"; return; }
        o=$(owners)
        [[ $o -eq 2 ]] && ok "run $i: CONTROL fired: no supervisor, keepalived dead on a: hav4_51 + 10.77.0.1 stay on a, b took over: $o owners of 10.77.0.1" || bad "run $i: control: owners=$o (expected 2)"
    else bad "run $i: CONTROL did not fire (a lost its interface without a supervisor): the test proves nothing"; V a 'systemctl is-active patronus-ha-identity; ps -eo pid,etime,args | grep -E "[p]atronus|[k]eepalived"; journalctl -u patronus-ha-identity --no-pager | tail; ip -br addr; cat /run/patronus/ha-v2-notify.log'; return; fi
    # PROBE (informational, not a pass/fail of R7): the unit as shipped with keepalived's stock pid files (VRRP child pid in /run/vrrp.pid, the unit reads /run/keepalived_vrrp.pid)
    stop_all; up_pair stock || { bad "run $i: stock pair did not come up"; return; }
    r=$(kill_both_a); sleep 3
    if V a 'test -e /sys/class/net/hav4_51'; then say "info - run $i: STOCK keepalived pid layout + shipped unit: NOT cleaned, hav4_51 stays on a (supervisor reads /run/keepalived_vrrp.pid, keepalived writes /run/vrrp.pid)"; else say "info - run $i: stock pid layout: cleaned"; fi
    # TREATMENT: the real unit (prepare + supervise), keepalived writing its VRRP pid where the unit reads it
    stop_all; up_pair unit || { bad "run $i: pair did not come up"; return; }
    V a 'systemctl is-active patronus-ha-identity' >/dev/null || { bad "run $i: supervisor unit not active"; return; }
    local ord=vm; [[ $((i % 2)) -eq 0 ]] && ord=mv
    r=$(kill_both_a $ord); ms=${r%%|*}; gone=$(cut -d'|' -f2 <<<"$r")
    if [[ $gone -eq 1 && $ms -le 2000 ]]; then ok "run $i: supervisor removed hav4_51 and hav6_51 ${ms} ms after kill -9 of both keepalived processes (order $ord; $(cut -d'|' -f3 <<<"$r"))"; else bad "run $i: interfaces not gone within 2 s (gone=$gone ms=$ms)"; fi
    V a "ip -4 addr show | grep -q 'inet 10.77.0.1/24'" && bad "run $i: a still has 10.77.0.1 after the cleanup"
    wait_v 10 b "ip -4 addr show | grep -q 'inet 10.77.0.1/24'" || { bad "run $i: b did not take over"; return; }
    sleep 1
    o=$(owners)
    [[ $o -eq 1 ]] && ok "run $i: exactly one owner of 10.77.0.1 (b) after keepalived died alone on a" || bad "run $i: owners=$o"
    # the v6 side: a's fe80::1 and vMAC interface gone, b's present
    V a 'ip -6 addr show | grep -q "fe80::1/"' && bad "run $i: a still has fe80::1"
    V b 'ip -6 addr show dev hav6_51 | grep -q "fe80::1/"' && ok "run $i: b owns fe80::1, a does not" || bad "run $i: b does not own fe80::1"
}

case ${1:-} in
install) install_update ;;
r8) for ((k = 1; k <= $2; k++)); do run_r8 $k; done ;;
r7) for ((k = 1; k <= $2; k++)); do run_r7 $k; done ;;
*) echo "usage: $0 install|r8 N|r7 N"; exit 2 ;;
esac
stop_all
say "failures: $fails"
exit $((fails > 0))
