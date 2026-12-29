#!/bin/bash
# The HA v2 identity and gate units as shipped, under the REAL init system (run by ci/netlab/lan-services.sh in the Gentoo image:
# `NETLAB_TEST=ha-units-test.sh ci/netlab/lan-services.sh openrc|systemd`). Until now only the systemd units were tried (in a private
# namespace, by hand) and the OpenRC twins never ran at all.
#
# Proves for BOTH inits (least privilege, PRIVILEGES.md):
#   1. the service runs as its OWN account `patronus-ha`, not as root and not as the web UI's `patronus`
#   2. its capabilities are exactly CAP_NET_ADMIN + CAP_NET_RAW (+ CAP_KILL for the identity unit): effective, permitted and ambient sets
#   3. it can still do its work as that account: the standby guard table, the egress filter and the member sysctls exist; the gate
#      writes its status and installs its ruleset
#   4. the web UI's account cannot read the gate secret or the identity conf (files are root:patronus-ha, 0640, in a 0750 directory)
#   5. no_new_privs where the init supports it (systemd always; OpenRC's supervise-daemon from 0.52, the version is printed)
#   6. the service stops cleanly under the init
#   7. a restart of the identity unit while keepalived runs (an update on the active router) keeps the guard set and the gate's want
set -euo pipefail
INIT=${1:?usage: ha-units-test.sh openrc|systemd}
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok - $*"; }
wait_for() { local d=$1 s=$2; shift 2; local i; for i in $(seq 1 $((s * 2))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done; fail "timed out waiting for: $d"; }

echo "=== 0. install the binaries, the accounts, the HA files and the $INIT service files"
install -m755 /t/patronus-cli /usr/bin/patronus-cli
ln -sf patronus-cli /usr/bin/patronus
# the account and group names are the ones acct-user/patronus-ha and acct-group/patronus-ha create (gentoo/acct-*/patronus-ha)
getent group patronus >/dev/null || groupadd -r patronus
getent passwd patronus >/dev/null || useradd -r -g patronus -d /var/lib/patronus -s /sbin/nologin patronus
getent group patronus-ha >/dev/null || groupadd -r patronus-ha
getent passwd patronus-ha >/dev/null || useradd -r -g patronus-ha -d /var/lib/patronus-ha -s /sbin/nologin patronus-ha
install -d -o patronus -g patronus /var/lib/patronus /var/log/patronus
install -d -o root -g patronus -m 0750 /etc/patronus
install -d -o root -g patronus-ha -m 0750 /etc/patronus-ha
install -d -o patronus-ha -g patronus-ha -m 0750 /var/lib/patronus-ha
ip link add lanx type dummy
ip link set lanx up
ip link add wanx type dummy
ip link set wanx up
WANMAC=$(cat /sys/class/net/wanx/address)
printf '# Managed by Patronus (HA v2). Do not edit.\nbase=lanx\nvrid=51\n' >/etc/patronus-ha/identity.conf
printf 'abcdefabcdefabcdef\n' >/etc/patronus-ha/gate.secret
cat >/etc/patronus-ha/gate.args <<E
wan=wanx
node=ha-a
peer=ha-b
secret_file=/etc/patronus-ha/gate.secret
shared_mac=02:00:00:00:00:42
member_mac=$WANMAC
ctl=/run/patronus-ha/gate
state=/var/lib/patronus-ha/ha-gate.state
E
printf 'linksecret\n' >/etc/patronus-ha/link.secret
cat >/etc/patronus-ha/link.args <<LINKEOF
listen=127.0.0.1:7003
secret_file=/etc/patronus-ha/link.secret
leases=/var/lib/misc/dnsmasq.leases
hosts_dir=/var/lib/patronus-ha/dhcp-hosts.d
recv=/var/lib/patronus-ha/link-recv
state=/run/patronus/ha-state
LINKEOF
mkdir -p /var/lib/misc /run/patronus
printf '4102444800 aa:bb:cc:dd:ee:01 10.77.0.100 laptop *\n' >/var/lib/misc/dnsmasq.leases
chown root:patronus-ha /etc/patronus-ha/link.args /etc/patronus-ha/link.secret
chmod 0640 /etc/patronus-ha/link.args /etc/patronus-ha/link.secret
chown root:patronus-ha /etc/patronus-ha/identity.conf /etc/patronus-ha/gate.secret /etc/patronus-ha/gate.args
chmod 0640 /etc/patronus-ha/identity.conf /etc/patronus-ha/gate.secret /etc/patronus-ha/gate.args
case "$INIT" in
openrc)
    sed -i 's/^#\?rc_sys=.*/rc_sys="docker"/' /etc/rc.conf
    printf 'rc_provide="loopback net"\nrc_depend_strict="NO"\n' >>/etc/rc.conf
    mkdir -p /run/openrc && touch /run/openrc/softlevel
    for s in identity gate link; do install -m755 "/t/patronus-ha-$s.initd" "/etc/init.d/patronus-ha-$s"; done
    echo "OpenRC: $(openrc --version 2>&1 | head -1)"
    # the units order themselves after the firewall and before keepalived; neither is needed to test the unit itself
    sed -i 's/^\(    after \).*/\1/; s/^\(    before \).*/\1/; s/^    need localmount.*//' /etc/init.d/patronus-ha-identity /etc/init.d/patronus-ha-gate /etc/init.d/patronus-ha-link
    ;;
systemd)
    for s in identity gate link; do
        install -m644 "/t/patronus-ha-$s.service" /etc/systemd/system/
        # the real files order themselves after the firewall unit, which this test does not install
        sed -i 's/^After=.*/After=network.target/; s/^Before=.*//' "/etc/systemd/system/patronus-ha-$s.service"
    done
    systemctl daemon-reload
    ;;
esac

svc_start() { case "$INIT" in openrc) rc-service "$1" start ;; systemd) systemctl start "$1" ;; esac; }
svc_stop() { case "$INIT" in openrc) rc-service "$1" stop ;; systemd) systemctl stop "$1" ;; esac; }
svc_pid() { # the patronus process of a unit ($2 = subcommand)
    pgrep -f "^/usr/bin/patronus $2" | head -1
}
status_of() { grep "^$2:" "/proc/$1/status" | awk '{print $2}'; }
check_unit() { # NAME SUBCOMMAND-REGEX EXPECTED-CAPS
    local name=$1 sub=$2 want=$3 pid user
    local so
    so=$(svc_start "$name" 2>&1) || { echo "$so"; fail "$name did not start under $INIT"; }
    for _ in $(seq 1 40); do pgrep -f "^/usr/bin/patronus $sub" >/dev/null && break; sleep 0.5; done
    pgrep -f "^/usr/bin/patronus $sub" >/dev/null || {
        echo "--- $name did not stay up; init status, processes, log"
        case "$INIT" in openrc) rc-service "$name" status 2>&1 || true ;; systemd) systemctl status "$name" --no-pager 2>&1 | head -20 || true ;; esac
        ps -eo pid,user,args | grep -E 'patronus|supervise' | grep -v grep || true
        cat "/var/log/patronus/ha-${name#patronus-ha-}.log" 2>&1 | tail -20 || true
        ls -ld /var/log/patronus /run/patronus-ha /var/lib/patronus-ha /etc/patronus-ha 2>&1 || true
        echo "--- by hand, as the account (setpriv, no capabilities):"
        timeout 3 setpriv --reuid patronus-ha --regid patronus-ha --clear-groups /usr/bin/patronus ${sub%% run*} run 2>&1 | tail -5 || true
        fail "$name process is gone"
    }
    pid=$(svc_pid "$name" "$sub")
    user=$(ps -o user= -p "$pid" | tr -d ' ')
    [[ $user == patronus-ha ]] || fail "$name runs as '$user', not patronus-ha"
    ok "$name runs as its own account patronus-ha (pid $pid)"
    local eff prm amb bnd nnp
    eff=$(status_of "$pid" CapEff)
    prm=$(status_of "$pid" CapPrm)
    amb=$(status_of "$pid" CapAmb)
    bnd=$(status_of "$pid" CapBnd)
    nnp=$(status_of "$pid" NoNewPrivs)
    echo "  $name: CapEff=$eff CapPrm=$prm CapAmb=$amb CapBnd=$bnd NoNewPrivs=$nnp"
    [[ $((16#$eff)) -eq $((want)) ]] || fail "$name: CapEff 0x$eff, wanted $(printf '0x%x' "$want")"
    [[ $((16#$prm)) -eq $((want)) ]] || fail "$name: CapPrm 0x$prm, wanted $(printf '0x%x' "$want")"
    [[ $((16#$amb)) -eq $((want)) ]] || fail "$name: CapAmb 0x$amb, wanted $(printf '0x%x' "$want")"
    ok "$name has exactly the capabilities $(printf '0x%x' "$want") (effective, permitted, ambient)"
    if [[ $nnp == 1 ]]; then
        ok "$name: no_new_privs is set"
    elif [[ $INIT == openrc ]]; then
        echo "NOTE: $name: NoNewPrivs=$nnp under this OpenRC ($(openrc --version 2>&1 | head -1)); supervise-daemon sets it from 0.52. The account and capability limits hold."
    else
        fail "$name: NoNewPrivs=$nnp under systemd"
    fi
}

echo "=== 1. the identity unit"
check_unit patronus-ha-identity 'ha-identity run' $((0x3020))
wait_for "the guard table" 10 nft list table inet patronus_ha_guard
ok "the unprivileged identity unit installed the standby guard (nft table patronus_ha_guard)"
wait_for "the member sysctls" 10 test "$(cat /proc/sys/net/ipv6/conf/lanx/accept_ra)" = 0
ok "and wrote the member sysctls under /proc/sys/net (accept_ra=0 on the base NIC)"
tcf=$(tc filter show dev lanx egress 2>/dev/null || true)
[[ -n $tcf ]] || tcf=$(tc filter show dev lanx 2>/dev/null || true)
[[ -n $tcf ]] || fail "no tc filter on lanx (the router-flag egress filter)"
ok "and installed the router-flag egress filter (tc clsact)"

echo "=== 2. the gate unit"
check_unit patronus-ha-gate 'ha-gate' $((0x3000))
wait_for "the gate status file" 20 test -s /run/patronus-ha/gate/status
ok "the unprivileged gate wrote its status in /run/patronus-ha/gate"
nfts=$(nft list tables 2>/dev/null || true)
[[ $nfts == *patronus* ]] || fail "the gate installed no nft table"
ok "and installed its nft tables"

echo "=== 2b. the lease sync unit (no capability at all)"
check_unit patronus-ha-link 'ha-link' 0
port_up() { local o; o=$(ss -ltn 2>/dev/null) || return 1; [[ $o == *:7003\ * ]]; }
wait_for "the link port" 10 port_up
ok "the unprivileged sync unit listens on 7003"
wait_for "the reservations file" 10 test -e /var/lib/patronus-ha/dhcp-hosts.d/synced
ok "and keeps the dnsmasq reservations file (empty: this member holds the lease itself)"

echo "=== 3. the web UI's account cannot read what only the HA account may"
for f in /etc/patronus-ha/gate.secret /etc/patronus-ha/identity.conf /etc/patronus-ha/link.secret; do
    if su -s /bin/sh patronus -c "cat $f" >/dev/null 2>&1; then fail "the web UI account (patronus) can read $f"; fi
done
ok "patronus (the web UI) cannot read the gate secret or the identity conf"
su -s /bin/sh patronus-ha -c 'cat /etc/patronus-ha/gate.secret' >/dev/null 2>&1 || fail "patronus-ha cannot read its own secret"
ok "patronus-ha can"

echo "=== 3b. an update restarts the identity unit on the ACTIVE router: it must stay the master"
# keepalived is not part of this test: two sleeping processes with its pid files stand in for "keepalived is running"
sleep 600 & KA_MAIN=$!
sleep 600 & KA_VRRP=$!
echo "$KA_MAIN" >/run/keepalived.pid
echo "$KA_VRRP" >/run/keepalived_vrrp.pid
nft add element inet patronus_ha_guard master '{ "hav4_51", "hav6_51" }'
printf '1\n' >/run/patronus-ha/gate/want
svc_stop patronus-ha-identity >/dev/null 2>&1 || fail "the identity unit did not stop for the restart"
wait_for "the old identity process to be gone" 10 bash -c '! pgrep -f "^/usr/bin/patronus ha-identity run"'
svc_start patronus-ha-identity >/dev/null 2>&1 || fail "the identity unit did not start again"
wait_for "the identity unit to be back" 20 pgrep -f "^/usr/bin/patronus ha-identity run"
# the guard is rebuilt by the new life of the unit: wait until the table was replaced and has its rules again
wait_for "the guard table" 10 nft list chain inet patronus_ha_guard pre
sleep 1
sets=$(nft list set inet patronus_ha_guard master)
[[ $sets == *hav4_51* && $sets == *hav6_51* ]] || { echo "$sets"; fail "the restart emptied the guard set of the active router"; }
[[ $(cat /run/patronus-ha/gate/want) == 1 ]] || fail "the restart took the gate's want away from the active router"
ok "restarted while keepalived runs: the guard set and the gate's want=1 are kept"
# and a unit that starts WITHOUT keepalived (boot, crash, kill -9 of everything) starts as BACKUP, closed
svc_stop patronus-ha-identity >/dev/null 2>&1 || fail "the identity unit did not stop"
wait_for "the old identity process to be gone" 10 bash -c '! pgrep -f "^/usr/bin/patronus ha-identity run"'
kill "$KA_MAIN" "$KA_VRRP" 2>/dev/null || true
wait "$KA_MAIN" "$KA_VRRP" 2>/dev/null || true
svc_start patronus-ha-identity >/dev/null 2>&1 || fail "the identity unit did not start"
wait_for "the identity unit to be back" 20 pgrep -f "^/usr/bin/patronus ha-identity run"
wait_for "the want file to be closed" 10 test "$(cat /run/patronus-ha/gate/want)" = 0
sets=$(nft list set inet patronus_ha_guard master)
[[ $sets != *hav4_51* ]] || { echo "$sets"; fail "a unit that starts without keepalived kept the master set"; }
ok "started without keepalived: BACKUP, set empty, want=0"
rm -f /run/keepalived.pid /run/keepalived_vrrp.pid

echo "=== 4. stop under $INIT"
svc_stop patronus-ha-link >/dev/null 2>&1 || fail "the sync unit did not stop under $INIT"
svc_stop patronus-ha-gate >/dev/null 2>&1 || fail "the gate did not stop under $INIT"
svc_stop patronus-ha-identity >/dev/null 2>&1 || fail "the identity unit did not stop under $INIT"
wait_for "the processes to be gone" 10 bash -c '! pgrep -f "^/usr/bin/patronus ha-(identity run|gate|link)"'
ok "both units stopped cleanly"
echo "PASS ha-units-test ($INIT)"
