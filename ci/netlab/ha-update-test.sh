#!/usr/bin/env bash
# Automatic update of an HA PAIR (lane G + update policy), run by
# `NETLAB_TEST=ha-update-test.sh ci/netlab/lan-services.sh openrc|systemd`.
#
#   A = this container (rtr-lan 192.168.50.2): a complete Patronus (web as user patronus, applyd, REAL
#       keepalived through the init system) running the REAL `patronus autoupdate run` as root
#   B = netns hb (hb0 192.168.50.3): a second complete Patronus (own store; its web serves
#       /api/ha/update-mark) PLUS a plain keepalived peer for the VRRP side; client = netns lan
#   VIP 192.168.50.254; only the package manager and the snapshot tool are stand-ins (a fake emerge
#   that keeps a package database, as in crates/patronus-cli/tests/autoupdate_harness.rs)
#
# Proves, with the real peer read (curl over HTTPS, the peer's TLS key pinned, the operator key on stdin),
# the real role from keepalived and the real hand-over (ha_maint) on A: a node that cannot read its peer
# does nothing; the BACKUP updates first while the VIP stays on the active node; the ACTIVE node waits
# for the backup; it also waits while the backup has not been healthy for the soak time and while the
# peer is updating; then it hands the VIP over, updates, takes it back, and the VIP is away for no more
# than a normal failover.

set -euo pipefail
INIT=${1:?openrc|systemd}

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok - $*"; }
N() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
# fingerprint of B's ruleset without the hit counters (they move with every packet)
rs_sum() { ip netns exec hb nft list ruleset | sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/' | md5sum | cut -c1-12; }
has() { grep -qF -- "$2" <<<"$1" || fail "$3: $1"; }
wait_for() { # DESC SECONDS cmd...
  local d=$1 s=$2; shift 2
  for i in $(seq 1 $((s * 2))); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done
  { set +e; echo "--- sync state on A at the timeout"; api 2 GET /api/ha/sync >/dev/null; cat /tmp/api.out; echo; api 2 GET /api/ha/sync/history >/dev/null; cat /tmp/api.out; echo; echo "--- B 9878:"; N hb nft list ruleset | grep -n -B2 -A2 9878; echo "--- B rules:"; api 3 GET /api/firewall/rules >/dev/null; cat /tmp/api.out; echo; } >&2
  fail "timed out waiting for: $d"
}

echo "=== 0. install the shipped binaries and $INIT service files"
install -m755 /t/patronus-cli /usr/bin/patronus-cli
ln -sf patronus-cli /usr/bin/patronus
install -m755 /t/patronus-web /usr/bin/patronus-web
getent group patronus >/dev/null || groupadd -r patronus
getent passwd patronus >/dev/null || useradd -r -g patronus -d /var/lib/patronus -s /sbin/nologin patronus
install -d -o patronus -g patronus /var/lib/patronus /var/log/patronus
install -d -o root -g patronus -m 0750 /etc/patronus
install -d -o patronus -g patronus -m 0700 /etc/patronus/tls
# Host AppArmor profiles for wg/wg-quick (loaded on some runners) capture the exec by RESOLVED path and deny
# /var/lib/patronus/net/wireguard ("wg syncconf: fopen: Permission denied"): move the binaries to a path no
# profile names and leave symlinks (same fix as vpn-services-test.sh and ci/netlab/run.sh).
mkdir -p /usr/local/lib/netlab-bin
for b in wg wg-quick; do
  p=$(command -v "$b") || continue
  [ -L "$p" ] || { mv "$p" "/usr/local/lib/netlab-bin/$b" && ln -s "/usr/local/lib/netlab-bin/$b" "$p"; }
done
printf '[network]\nwan_interface = "rtr-wan"\nlan_interface = "rtr-lan"\n' > /etc/patronus/patronus.toml
case "$INIT" in
openrc)
  sed -i 's/^#\?rc_sys=.*/rc_sys="docker"/' /etc/rc.conf
  printf 'rc_provide="loopback net"\nrc_depend_strict="NO"\n' >> /etc/rc.conf
  mkdir -p /run/openrc && touch /run/openrc/softlevel
  for s in applyd web firewall; do install -m755 "/t/patronus-$s.initd" "/etc/init.d/patronus-$s"; done
  ;;
systemd)
  for s in applyd web firewall; do install -m644 "/t/patronus-$s.service" /etc/systemd/system/; done
  systemctl daemon-reload
  ;;
fake)
  # no init system: an OpenRC look-alike for keepalived and conntrackd
  mkdir -p /run/openrc /etc/init.d
  for s in keepalived conntrackd; do printf '#!/bin/sh\n' > /etc/init.d/$s; chmod +x /etc/init.d/$s; done
  cat > /usr/local/sbin/rc-service <<'EOF2'
#!/bin/sh
case "$1" in
  keepalived) CMD="/usr/sbin/keepalived -n -l -D"; ;;
  conntrackd) CMD="/usr/sbin/conntrackd -C /etc/conntrackd/conntrackd.conf"; ;;
  *) exit 1 ;;
esac
P=/tmp/svc-$1.pid
up() { [ -f $P ] && kill -0 "$(cat $P)" 2>/dev/null; }
start() { up || { setsid $CMD >/tmp/svc-$1.log 2>&1 & echo $! > $P; sleep 1; }; }
stop() { up && kill "$(cat $P)"; rm -f $P; sleep 0.5; }
case "$2" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status) up && echo " * status: started" || echo " * status: stopped" ;;
esac
EOF2
  chmod +x /usr/local/sbin/rc-service
  printf '#!/bin/sh\nexit 0\n' > /usr/local/sbin/rc-update; chmod +x /usr/local/sbin/rc-update
  ;;
esac


echo "=== 1. topology: A (this container), B (netns hb), a client, one LAN segment"
ip netns add sw; ip netns add hb; ip netns add lan
ip link add rtr-lan type veth peer name sw-a netns sw
ip link add hb0 netns hb type veth peer name sw-b netns sw
ip link add lan0 netns lan type veth peer name sw-c netns sw
N sw ip link add br0 type bridge
for p in sw-a sw-b sw-c; do N sw ip link set $p master br0; N sw ip link set $p up; done
N sw ip link set br0 up
ip link add rtr-wan type dummy; ip addr add 203.0.113.2/24 dev rtr-wan; ip link set rtr-wan up
N hb ip link add hb-wan type dummy; N hb ip addr add 203.0.113.3/24 dev hb-wan; N hb ip link set hb-wan up
ip addr add 192.168.50.2/24 dev rtr-lan; ip link set rtr-lan up
N hb ip link set lo up; N hb ip addr add 192.168.50.3/24 dev hb0; N hb ip link set hb0 up
N lan ip link set lo up; N lan ip addr add 192.168.50.10/24 dev lan0; N lan ip link set lan0 up
ok "A 192.168.50.2, B 192.168.50.3, client 192.168.50.10"

echo "=== 2. A: boot + applyd + web as user patronus"
APPLY=$(patronus apply 2>&1) || { echo "$APPLY"; fail "patronus apply on A"; }
case "$INIT" in
  openrc) rc-service patronus-applyd start; rc-service patronus-web start ;;
  systemd) systemctl start patronus-applyd patronus-web ;;
esac
for i in $(seq 1 60); do N lan curl -sk -o /dev/null https://192.168.50.2/login && break; sleep 0.5; done
getent group patronus-admin >/dev/null || groupadd -r patronus-admin
id nladmin >/dev/null 2>&1 || useradd -m -G patronus-admin -s /bin/sh nladmin
PASS="Nl-$(head -c9 /dev/urandom | base64 | tr -d '/+=')-1a"
echo "nladmin:$PASS" | chpasswd -c SHA512
# api HOST METHOD PATH [DATA] [extra curl args via CURL_EXTRA]: jar per host
api() { # HOST METHOD PATH [DATA]
  local h=$1 m=$2 p=$3; shift 3
  local data=(); [ $# -ge 1 ] && data=(-d "$1")
  N lan curl -sk -b /t/jar-$h -c /t/jar-$h -o /tmp/api.out -w '%{http_code}' -X "$m" \
     -H 'content-type: application/json' "${data[@]}" "https://192.168.50.$h$p"
}
want() { local w=$1; shift; local code; code=$(api "$@"); [ "$code" = "$w" ] || fail "$2 $3 -> $code (want $w): $(cat /tmp/api.out)"; }
jget() { python3 -c "import json,sys; d=json.load(open('/tmp/api.out')); print($1)"; }
want 200 2 POST /api/auth/login "{\"username\":\"nladmin\",\"password\":\"$PASS\"}"
ok "A is up"

echo "=== 3. B: a second Patronus with its own store in a private mount namespace"
rm -rf /t/b; mkdir -p /t/b/etc/tls /t/b/var /t/b/run /t/b/log
# B's service control: its daemons run in B's own network namespace, from B's private config files
# (the real init system lives outside B's namespaces and would start them in A's)
mkdir -p /t/b/bin /t/b/svc /t/b/misc /t/b/openrc /t/b/ovl
mount -t tmpfs tmpfs /t/b/ovl; mkdir /t/b/ovl/up /t/b/ovl/work
cat > /t/b/bin/svcshim <<'SHIM'
#!/bin/bash
S=/t/b/svc
D=$(dirname "$0")
tool=$(basename "$0")
cmd_for() {
  case "$1" in
    dnsmasq) echo "dnsmasq -k -C /etc/dnsmasq.conf" ;;
    keepalived) echo "keepalived -n -l -f /etc/keepalived/keepalived.conf" ;;
    conntrackd) echo "conntrackd -C /etc/conntrackd/conntrackd.conf" ;;
    *) return 1 ;;
  esac
}
up() { [ -f "$S/$1.pid" ] && kill -0 "$(cat "$S/$1.pid")" 2>/dev/null; }
rec() { [ -d /run/openrc/started ] || return 0; if [ "$2" = on ]; then ln -sf /etc/init.d/"$1" /run/openrc/started/"$1"; else rm -f /run/openrc/started/"$1"; fi; }
start() { up "$1" || { setsid $(cmd_for "$1") >"$S/$1.log" 2>&1 </dev/null & echo $! > "$S/$1.pid"; sleep 1; }; rec "$1" on; }
stop() { if up "$1"; then kill "$(cat "$S/$1.pid")"; for i in 1 2 3 4 5 6 7 8 9 10; do up "$1" || break; sleep 0.3; done; fi; rm -f "$S/$1.pid"; rec "$1" off; }
act() {
  case "$2" in
    start) start "$1" ;;
    stop) stop "$1" ;;
    restart|reload) stop "$1"; start "$1" ;;
    status|is-active) if up "$1"; then [ "$tool" = systemctl ] && echo active || echo " * status: started"; else [ "$tool" = systemctl ] && echo inactive || echo " * status: stopped"; return 3; fi ;;
  esac
}
real() { exec env PATH="${PATH#$D:}" "$tool" "$@"; }
case "$tool" in
  rc-service)
    n=$1; a=${!#}
    cmd_for "$n" >/dev/null || real "$@"
    act "$n" "$a"; exit $? ;;
  rc-update) exit 0 ;;
  systemctl)
    args=(); for x in "$@"; do case "$x" in --*) ;; *) args+=("$x") ;; esac; done
    a=${args[0]:-}; n=${args[1]:-}
    case "$a" in
      is-system-running) echo running; exit 0 ;;
      daemon-reload|reset-failed) exit 0 ;;
      enable|disable) cmd_for "$n" >/dev/null && exit 0 ;;
      is-enabled) cmd_for "$n" >/dev/null && exit 0 ;;
      start|stop|restart|reload|is-active) cmd_for "$n" >/dev/null && { act "$n" "$a"; exit $?; } ;;
    esac
    real "$@" ;;
esac
SHIM
chmod +x /t/b/bin/svcshim
for t in rc-service rc-update systemctl; do ln -sf svcshim /t/b/bin/$t; done
printf '[network]\nwan_interface = "hb-wan"\nlan_interface = "hb0"\n' > /t/b/etc/patronus.toml
cat > /t/b/boot.sh <<'SH'
#!/bin/sh
export PATH=/t/b/bin:$PATH
# /etc is an overlay with a private upper layer: B's daemon configs (dnsmasq.conf, keepalived, ...) never
# touch A's (a bind-mounted file cannot be replaced atomically, and the shared one would be A's)
mount -t overlay overlay -o lowerdir=/etc,upperdir=/t/b/ovl/up,workdir=/t/b/ovl/work /etc
mkdir -p /var/lib/misc
mount --bind /t/b/misc /var/lib/misc
# OpenRC's own records: a private copy, so B's shimmed daemons are recorded as B's, not A's
if [ -d /run/openrc ]; then
  cp -a /run/openrc/. /t/b/openrc/
  for n in dnsmasq keepalived conntrackd; do rm -f /t/b/openrc/started/$n; done
  mount --bind /t/b/openrc /run/openrc
fi
mount --bind /t/b/etc /etc/patronus
mount --bind /t/b/var /var/lib/patronus
mount --bind /t/b/run /run/patronus
chmod 755 /run/patronus
patronus apply >/t/b/log/apply.log 2>&1 || { echo "B apply failed" >&2; cat /t/b/log/apply.log >&2; exit 1; }
patronus applyd >/t/b/log/applyd.log 2>&1 &
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do [ -S /run/patronus/applyd.sock ] && break; sleep 0.5; done
exec patronus-web >/t/b/log/web.log 2>&1
SH
chmod +x /t/b/boot.sh
ip netns exec hb unshare -m --propagation private /t/b/boot.sh &
B_PID=$!
for i in $(seq 1 90); do N lan curl -sk -o /dev/null https://192.168.50.3/login && break; sleep 0.5; done
N lan curl -sk -o /dev/null https://192.168.50.3/login || { cat /t/b/log/*.log; fail "B's web UI did not come up"; }
want 200 3 POST /api/auth/login "{\"username\":\"nladmin\",\"password\":\"$PASS\"}"
ok "B is up (own store, own nftables, 192.168.50.3)"

echo "=== 4. B accepts pushes: a dedicated operator key, its TLS pin"
want 200 3 GET /api/ha/sync
PIN_B=$(jget "d['own_pin']")
case "$PIN_B" in sha256//*) ;; *) fail "B shows no TLS pin: $PIN_B" ;; esac
want 201 3 POST /api/system/api-keys '{"name":"ha-sync","scope":"operator"}'
KEY=$(jget "d['token']")
NB_RULES_BEFORE=$(rs_sum)
want 200 3 PUT /api/ha/sync/settings '{"accept":true}'
ok "B: accept on, operator key made, pin $PIN_B"


echo "=== 5. B's VRRP side: a plain keepalived (priority 200) next to B's Patronus; the VIP is 192.168.50.254"
mkdir -p /t/hb
HASH_PW=hapass12
cat > /t/hb/keepalived.conf <<CF
global_defs {
    router_id hb
    enable_script_security
    script_user root
}
vrrp_instance PAT_B {
    state BACKUP
    interface hb0
    virtual_router_id 51
    priority 200
    advert_int 1
    authentication {
        auth_type PASS
        auth_pass $HASH_PW
    }
    unicast_src_ip 192.168.50.3
    unicast_peer {
        192.168.50.2
    }
    virtual_ipaddress {
        192.168.50.254/24 dev hb0
    }
}
CF
ip netns exec hb keepalived -n -P -l -D -f /t/hb/keepalived.conf -p /t/hb/ka.pid -r /t/hb/vrrp.pid >/t/hb/ka.log 2>&1 &
B_KA=$!
b_has_vip() { N hb ip -4 -br addr show dev hb0 | grep ' 192.168.50.254/24' >/dev/null; }
a_has_vip() { ip -4 -br addr show dev rtr-lan | grep ' 192.168.50.254/24' >/dev/null; }
ha_state() { api 2 GET /api/ha >/dev/null; python3 -c 'import json; print(json.load(open("/tmp/api.out"))["status"]["state"])'; }
state_is() { [ "$(ha_state 2>/dev/null)" = "$1" ]; }
wait_for "B holds the VIP" 20 b_has_vip
ok "B's keepalived is MASTER with the VIP"

echo "=== 6. A: HA from the API (priority 100, next to B's 200): A is BACKUP"
want 201 2 POST /api/ha/vips '{"name":"lan-gw","interface":"@lan","address":"192.168.50.254/24","vrid":51}'
want 200 2 PUT /api/ha/settings "{\"enabled\":true,\"priority\":100,\"preempt\":true,\"password\":\"$HASH_PW\",\"peer\":\"192.168.50.3\"}"
wait_for "A's keepalived" 30 sh -c "pgrep -x keepalived >/dev/null"
wait_for "A reports BACKUP" 30 state_is BACKUP
a_has_vip && fail "A holds the VIP next to the higher priority B"
ok "A is BACKUP, the VIP is on B"

echo "=== 7. A reads B's update mark: the peer's address, TLS pin and operator key"
# B's own web serves /api/ha/update-mark; the engine on A reads it the way production does
want 200 2 PUT /api/ha/sync/settings "{\"peer_url\":\"https://192.168.50.3\",\"peer_pin\":\"$PIN_B\"}"
# the mark B publishes (what `patronus autoupdate run` on B writes: version, state, healthy_since)
b_mark() { # VERSION STATE HEALTHY_SINCE|null TARGET
  python3 - "$1" "$2" "$3" "$4" <<'PY'
import sqlite3, sys, json, time
v, st, hs, tg = sys.argv[1:5]
m = {"version": v, "state": st, "target": tg, "since": int(time.time()) - 5,
     "healthy_since": None if hs == "null" else int(hs), "health": None}
c = sqlite3.connect("/t/b/var/config.db", timeout=20)
c.execute("INSERT INTO system_config (key, value, updated_at) VALUES ('update.ha_mark', ?, strftime('%s','now')) "
          "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (json.dumps(m),))
c.commit()
PY
}
a_kv() { # KEY VALUE: A's store (the web holds it open; sqlite serialises)
  python3 - "$1" "$2" <<'PY'
import sqlite3, sys
c = sqlite3.connect("/var/lib/patronus/config.db", timeout=20)
c.execute("INSERT INTO system_config (key, value, updated_at) VALUES (?, ?, strftime('%s','now')) "
          "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (sys.argv[1], sys.argv[2]))
c.commit()
PY
}
NOW=$(date +%s)
b_mark 0.3.1 idle null ""
N lan curl -sk -H "Authorization: Bearer $KEY" https://192.168.50.3/api/ha/update-mark >/tmp/mark.out
has "$(cat /tmp/mark.out)" '"version":"0.3.1"' "B's mark is not served to the operator key"
code=$(N lan curl -sk -o /dev/null -w '%{http_code}' https://192.168.50.3/api/ha/update-mark); [ "$code" = 401 ] || fail "the mark is served without a key ($code)"
ok "B serves its update mark to its operator key only"

echo "=== 8. the engine on A: a package manager stand-in, the real policy, journal, snapshot step and HA logic"
AU=/t/au; rm -rf $AU
mkdir -p $AU/bin $AU/fake $AU/root/proc/sys/kernel $AU/root/var/db/pkg/net-firewall/patronus-0.3.1 $AU/root/usr/bin \
         $AU/root/var/log $AU/root/etc/portage $AU/root/var/lib/patronus $AU/overlay/net-firewall/patronus
echo "rpool/ROOT/gentoo / zfs rw 0 0" > $AU/root/proc/mounts
echo 6.12.0 > $AU/root/proc/sys/kernel/osrelease
echo 0.3.1 > $AU/root/usr/bin/patronus-version
for v in 0.3.1 0.3.2 0.4.0; do : > $AU/overlay/net-firewall/patronus/patronus-$v.ebuild; done
cat > /t/au/fake/lib.sh <<'LIB_EOF'
F="$FAKE"; R="$AU_ROOT"; V="$R/var/db/pkg/net-firewall"
echo "$(basename "$0") $*" >> "$F/calls.log"
die() { if [ "$FAKE_DIE_AT" = "$1" ] && [ ! -e "$F/died" ]; then touch "$F/died"; echo "$1" > "$F/died"; kill -9 $PPID; exit 137; fi; }
ver() { cat "$R/usr/bin/patronus-version" 2>/dev/null; }
cur() { ls "$V" 2>/dev/null | sed -n 's/^patronus-\([0-9][0-9.]*\)$/\1/p' | head -1; }
LIB_EOF
cat > /t/au/bin/patronus-be <<'FAKE_EOF'
#!/bin/sh
. "$FAKE/lib.sh"
[ "$1" = "--help" ] && exit 0
die snapshot
[ -n "$FAKE_SNAPSHOT_FAIL" ] && { echo "cannot snapshot: pool is full"; exit 1; }
echo "snapshot $2"; echo "$2" >> "$F/snapshots"
FAKE_EOF
chmod +x /t/au/bin/patronus-be
cat > /t/au/bin/emaint <<'FAKE_EOF'
#!/bin/sh
. "$FAKE/lib.sh"
die sync
rc=${FAKE_SYNC_RC:-0}
echo " * Action: sync for repo: patronus, returned code = $rc"
exit $rc
FAKE_EOF
chmod +x /t/au/bin/emaint
cat > /t/au/bin/df <<'FAKE_EOF'
#!/bin/sh
. "$FAKE/lib.sh"
echo "Filesystem 1024-blocks Used Available Capacity Mounted on"
echo "x 999999999 1 $(( ${FAKE_FREE_MB:-50000} * 1024 )) 1% /"
FAKE_EOF
chmod +x /t/au/bin/df
cat > /t/au/bin/quickpkg <<'FAKE_EOF'
#!/bin/sh
. "$FAKE/lib.sh"
die quickpkg
p="$PKGDIR/net-firewall/patronus"; mkdir -p "$p"
echo "binary package of $(cur)" > "$p/patronus-$(cur)-1.gpkg.tar"
echo ">>> Building package for net-firewall/patronus-$(cur)"
FAKE_EOF
chmod +x /t/au/bin/quickpkg
cat > /t/au/bin/emerge <<'FAKE_EOF'
#!/bin/sh
. "$FAKE/lib.sh"
last=""; for a in "$@"; do last="$a"; done
case "$*" in
  *--usepkgonly*)
    die rollback_emerge
    to="${last#*patronus-}"
    # like the real Portage: a -MERGING- directory of ANOTHER version is not its business
    for d in "$V"/patronus-[0-9]*; do rm -rf "$d"; done
    mkdir -p "$V/patronus-$to"; echo "$to" > "$R/usr/bin/patronus-version"
    echo "1: ::: completed emerge (1 of 1) net-firewall/patronus-$to to /" >> "$R/var/log/emerge.log"
    echo "restored $to from the binary package"
    ;;
  *"=net-firewall/patronus-"*)
    die emerge_start
    to="${last#*patronus-}"; from=$(cur)
    [ -n "$FAKE_EMERGE_FAIL" ] && { echo "!!! the build failed"; exit 1; }
    mkdir -p "$V/-MERGING-patronus-$to"; echo "$to" > "$R/usr/bin/patronus-version.new"
    [ -n "$FAKE_EMERGE_HANG" ] && sleep 600
    die emerge_mid
    rm -rf "$V/patronus-$from"; mkdir -p "$V/patronus-$to"
    mv "$R/usr/bin/patronus-version.new" "$R/usr/bin/patronus-version"; rm -rf "$V"/-MERGING-*
    die emerge_done
    echo "2: ::: completed emerge (1 of 1) net-firewall/patronus-$to to /" >> "$R/var/log/emerge.log"
    echo ">>> Installing net-firewall/patronus-$to"
    ;;
  *@world*)
    die world
    echo "world is up to date"
    ;;
  *) echo "emerge: unexpected $*"; exit 2 ;;
esac
FAKE_EOF
chmod +x /t/au/bin/emerge
a_kv update.policy all
a_kv update.track stable
a_kv update.offset_min 0
a_kv update.chosen yes
a_kv update.repo_location $AU/overlay
au() { # "YYYY-MM-DD HH:MM" [subcommand]: the engine as root, as the timer runs it
  env -i PATH="$AU/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin" HOME=/root FAKE=$AU/fake AU_ROOT=$AU/root FAKE_OLD=0.3.1 \
    PATRONUS_AU_ROOT=$AU/root PATRONUS_DB=/var/lib/patronus/config.db PATRONUS_VDB=$AU/root/var/db/pkg \
    PATRONUS_PORTAGE_CONFIGROOT=$AU/root/etc/portage PATRONUS_AU_NOW="$1" PATRONUS_AU_HEALTH_TRIES=3 \
    PATRONUS_AU_HEALTH_GAP_SECS=1 PATRONUS_AU_SYNC_DELAY_SECS=0 PATRONUS_AU_SERVICE_WAIT_SECS=10 \
    PATRONUS_AU_MIN_FREE_MB=100 PATRONUS_AU_MIN_FREE_TMP_MB=100 \
    patronus --db /var/lib/patronus/config.db autoupdate "${2:-run}" 2>&1
}
installed() { ls $AU/root/var/db/pkg/net-firewall | tr '\n' ' '; }
calls() { cat $AU/fake/calls.log 2>/dev/null || true; }
status_json() { python3 - <<'PY'
import sqlite3, json
c = sqlite3.connect("/var/lib/patronus/config.db", timeout=20)
r = c.execute("select value from system_config where key like 'update.%status%' or key='update.run_status'").fetchall()
print(r)
PY
}

echo "=== 9. no peer key: this node cannot see the other node and does nothing automatic"
OUT=$(au "2026-12-24 03:30") || true
echo "$OUT" | tail -n 5
[ "$(installed)" = "patronus-0.3.1 " ] || fail "updated without being able to read the peer: $(installed)"
case "$(calls)" in *emerge*|*snapshot*) fail "the package manager was called without a peer view: $(calls)";; esac
has "$OUT" "cannot see the other node" "no reason for the refusal"
ok "no peer key -> nothing done, the reason is stated"

echo "=== 10. a wrong key: still blind, still nothing"
patronus --db /var/lib/patronus/config.db autoupdate ha --peer-key "pat_wrong_wrong_wrong" >/dev/null
OUT=$(au "2026-12-25 03:30") || true
[ "$(installed)" = "patronus-0.3.1 " ] || fail "updated with a wrong peer key"
has "$OUT" "cannot see the other node" "wrong key not treated as blind"
ok "a wrong operator key -> nothing done"

echo "=== 11. the right key: A is BACKUP and B has not updated: the backup updates FIRST; the VIP stays on B"
patronus --db /var/lib/patronus/config.db autoupdate ha --peer-key "$KEY" --soak-min 1 >/dev/null
OUT=$(au "2026-12-26 03:30" plan) || true; echo "$OUT" | tail -n 8
b_has_vip || fail "B lost the VIP before the test"
N lan ping -i 0.2 -w 60 192.168.50.254 > /tmp/ping1.out 2>&1 &
PING=$!
OUT=$(au "2026-12-26 03:30") || { echo "$OUT"; fail "the engine failed on the backup"; }
echo "$OUT" | tail -n 8
kill -INT $PING 2>/dev/null; wait $PING 2>/dev/null || true
[ "$(installed)" = "patronus-0.4.0 " ] || { echo "$OUT"; calls; fail "the backup did not update first: $(installed)"; }
LOSS=$(sed -n 's/.* \([0-9]*\)% packet loss.*/\1/p' /tmp/ping1.out)
[ "${LOSS:-100}" = 0 ] || { cat /tmp/ping1.out; fail "the VIP was unreachable while the BACKUP updated (${LOSS}% loss)"; }
b_has_vip || fail "the VIP moved although only the backup was touched"
c=$(calls); case "$c" in *"patronus-be snapshot"*) ;; *) fail "no snapshot before the update";; esac
ok "A (backup) read B's mark, took the snapshot, updated 0.3.1 -> 0.4.0; the VIP stayed on B with 0% loss"

echo "=== 12. A publishes its mark (the peer's operator key on A is made here)"
# the update restarted A's web UI: a new login
for i in $(seq 1 40); do N lan curl -sk -o /dev/null https://192.168.50.2/login && break; sleep 0.5; done
want 200 2 POST /api/auth/login "{\"username\":\"nladmin\",\"password\":\"$PASS\"}"
want 201 2 POST /api/system/api-keys '{"name":"peer-mark","scope":"operator"}'
KEY_A=$(jget "d['token']")
N lan curl -sk -H "Authorization: Bearer $KEY_A" https://192.168.50.2/api/ha/update-mark >/tmp/markA.out || true
has "$(cat /tmp/markA.out)" '"version":"0.4.0"' "A's mark does not say it runs 0.4.0: $(cat /tmp/markA.out)"
ok "A publishes: version 0.4.0, healthy"

reset_a() { # put A back to 0.3.1 as if it had never updated
  rm -rf $AU/root/var/db/pkg/net-firewall/patronus-*; mkdir -p $AU/root/var/db/pkg/net-firewall/patronus-0.3.1
  echo 0.3.1 > $AU/root/usr/bin/patronus-version; rm -f $AU/fake/calls.log $AU/fake/snapshots
  rm -rf $AU/root/var/lib/patronus/autoupdate/run.json
}

echo "=== 13. A becomes the ACTIVE node (priority 250): the backup (B, not updated) goes first, A waits"
want 200 2 PUT /api/ha/settings "{\"enabled\":true,\"priority\":250,\"preempt\":true,\"password\":\"$HASH_PW\",\"peer\":\"192.168.50.3\"}"
wait_for "A is MASTER" 30 state_is MASTER
wait_for "A holds the VIP" 15 a_has_vip
reset_a; b_mark 0.3.1 idle null ""
OUT=$(au "2026-12-27 03:30") || true; echo "$OUT" | tail -n 4
[ "$(installed)" = "patronus-0.3.1 " ] || fail "the ACTIVE node updated before the backup: $(installed)"
has "$OUT" "backup updates first" "no reason for waiting"
case "$(calls)" in *emerge*|*snapshot*) fail "the active node touched the package manager: $(calls)";; esac
a_has_vip || fail "the VIP left the active node although it did nothing"
ok "active node + peer not updated -> waits (the backup updates first), nothing touched"

echo "=== 14. the peer is updating right now: never both"
b_mark 0.3.1 updating null 0.4.0
OUT=$(au "2026-12-28 03:30") || true
[ "$(installed)" = "patronus-0.3.1 " ] || fail "updated while the other node was updating"
has "$OUT" "never both at once" "no reason for waiting"
ok "peer in state updating -> waits (never both at once)"

echo "=== 15. the peer is updated but has been healthy for seconds only: wait for the soak time (1 min here)"
b_mark 0.4.0 idle $(( $(date -d "2026-12-29 03:30" +%s) - 20 )) 0.4.0
OUT=$(au "2026-12-29 03:30") || true
[ "$(installed)" = "patronus-0.3.1 " ] || fail "updated before the first node had been healthy long enough"
has "$OUT" "healthy for" "no soak reason"
ok "peer healthy for 20 s of 1 min -> waits"

echo "=== 16. the peer has been healthy for long enough: the ACTIVE node hands the VIP over, updates, takes it back"
b_mark 0.4.0 idle $(( $(date -d "2026-12-30 03:30" +%s) - 3600 )) 0.4.0
vip_log=/tmp/vip.log; : > $vip_log
( while :; do if a_has_vip; then echo "$(date +%s.%N) A"; elif b_has_vip; then echo "$(date +%s.%N) B"; else echo "$(date +%s.%N) none"; fi; sleep 0.1; done > $vip_log ) &
SAMPLER=$!
N lan ping -i 0.2 -w 120 192.168.50.254 > /tmp/ping2.out 2>&1 &
PING=$!
OUT=$(au "2026-12-30 03:30") || { echo "$OUT"; kill $SAMPLER $PING 2>/dev/null; fail "the engine failed on the second node"; }
echo "$OUT" | tail -n 12
sleep 12   # preempt: A takes the VIP back after maintenance
kill $SAMPLER; kill -INT $PING 2>/dev/null; wait $PING 2>/dev/null || true
[ "$(installed)" = "patronus-0.4.0 " ] || { echo "$OUT"; calls; fail "the second node did not update: $(installed)"; }
python3 - <<'PY' || fail "VIP timeline"
rows = [l.split() for l in open('/tmp/vip.log') if len(l.split()) == 2]
seq = []
for t, w in rows:
    if not seq or seq[-1][1] != w:
        seq.append((float(t), w))
names = [w for _, w in seq]
print("VIP holder timeline:", [(round(t - seq[0][0], 1), w) for t, w in seq])
assert "B" in names, "the VIP never went to the other node during the update"
assert names[0] == "A" and names[-1] == "A", "the VIP did not return to the active node"
gap = 0.0
for (t0, w0), (t1, w1) in zip(seq, seq[1:]):
    if w0 == "none":
        gap += t1 - t0
print("time with no holder: %.1f s" % gap)
assert gap <= 5.0, "no holder for %.1f s" % gap
PY
LOSS=$(sed -n 's/.* \([0-9]*\)% packet loss.*/\1/p' /tmp/ping2.out)
SENT=$(sed -n 's/^\([0-9]*\) packets transmitted.*/\1/p' /tmp/ping2.out)
echo "ping of the VIP during the update: ${LOSS}% of $SENT"
[ "${LOSS:-100}" -le 10 ] || { cat /tmp/ping2.out; fail "the VIP was unreachable for too long during the active node's update (${LOSS}% loss)"; }
case "$(calls)" in *"patronus-be snapshot"*) ;; *) fail "no snapshot before the active node's update";; esac
ok "the active node updated only after the backup was healthy for the soak time: VIP on B during the update (a normal failover), back on A after"
echo "=== lane G update (HA pair, $INIT): all checks passed"
