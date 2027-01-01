#!/usr/bin/env bash
# Lane G, HA configuration sync v2 (redesign 2.2.G) between TWO Patronus routers (run by
# `NETLAB_TEST=ha-sync-v2-test.sh ci/netlab/lan-services.sh openrc|systemd`). Same topology as
# ha-sync-test.sh: A = this container (the SOURCE, real init), B = netns hb (the TARGET, own store).
#
# Proves, with sync v2 switched on (it is off by default):
#  - the WHOLE configuration reaches B (firewall rule, NAT rule, alias, DHCP pool, DNS override, no section
#    list), B's own interfaces / ha.* keys / accounts are untouched (local values stay local);
#  - generation and hash: B reports the generation it holds and that its configuration equals A's;
#  - the self-test runs on B by itself every 60 s (not only after an apply) and goes RED when someone
#    changes B by hand, green again after the next push; the HA page API shows generation, match, result, time;
#  - a document with a newer schema is refused with HTTP 409 and a reason, B unchanged and still green; an
#    older generation, a role B does not have and a v2 document sent to a node with v2 off are refused the same way;
#  - v2 is off by default: a fresh pair uses the section sync until it is switched on.
set -euo pipefail
INIT=${1:?openrc|systemd}

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok - $*"; }
N() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
# This test does not source lib.sh. The sqlite3 CLI waits 0 ms for a lock by default, and both stores are live (A's web, B's web and
# applyd commit into them), so a write that lands in a commit window died with "Error in 2nd command line argument: database is locked"
# (ha-sync-v2-test.sh openrc, 5 commits). Wait for the lock like the product does (20 s busy_timeout), as lib.sh does for the other lanes.
sqlite3() { command sqlite3 -cmd ".timeout ${NL_SQLITE_BUSY_MS:-10000}" "$@"; }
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

db_b() { python3 -c "import sqlite3,sys; print(sqlite3.connect('/t/b/var/config.db').execute(sys.argv[1]).fetchone()[0])" "$1"; }
db_b_all() { python3 -c "import sqlite3,sys; print('|'.join(map(str,sorted(sqlite3.connect('/t/b/var/config.db').execute(sys.argv[1]).fetchall()))))" "$1"; }
db_a() { python3 -c "import sqlite3,sys; print(sqlite3.connect('/var/lib/patronus/config.db').execute(sys.argv[1]).fetchone()[0])" "$1"; }

echo "=== 4. sync v2 is off by default; the pair is set up for it"
want 200 2 GET /api/ha/sync
[ "$(jget "d['settings']['v2']")" = False ] || fail "sync v2 is on by default"
want 200 3 GET /api/ha/sync
PIN_B=$(jget "d['own_pin']")
case "$PIN_B" in sha256//*) ;; *) fail "B shows no TLS pin: $PIN_B" ;; esac
want 201 3 POST /api/system/api-keys '{"name":"ha-sync","scope":"operator"}'
KEY=$(jget "d['token']")
# an OPT1 segment on both (the DHCP pool names @opt1: B must have that role, see the roles_missing check below)
ip link add rtr-opt1 type dummy; ip link set rtr-opt1 up
N hb ip link add hb-opt1 type dummy; N hb ip link set hb-opt1 up
want 200 2 PUT /api/interfaces/rtr-opt1 '{"role":"opt1","ipv4_mode":"static","ipv4":["192.168.60.2/24"]}'
want 200 3 PUT /api/interfaces/hb-opt1 '{"role":"opt1","ipv4_mode":"static","ipv4":["192.168.60.3/24"]}'
# values that belong to B alone, and an A-side host name that must never arrive
sqlite3 /t/b/var/config.db "INSERT OR REPLACE INTO lan_settings (key,value,updated_at) VALUES ('ha.priority','77',1); INSERT OR REPLACE INTO system_config (key,value,updated_at) VALUES ('general.hostname','bravo-local',1);"
sqlite3 /var/lib/patronus/config.db "INSERT OR REPLACE INTO system_config (key,value,updated_at) VALUES ('general.hostname','alpha-local',1);"
B_IFACES=$(db_b_all "select name,role from interfaces")
B_LOCAL=$(db_b_all "select key,value from lan_settings where key like 'ha.%' and key not like 'ha.cfgsync.%'")
B_USERS=$(db_b_all "select username from web_users")
want 200 3 PUT /api/ha/sync/settings '{"accept":true,"v2":true}'
want 200 2 PUT /api/ha/sync/settings "{\"push\":true,\"v2\":true,\"api_key\":\"$KEY\",\"peer_pin\":\"$PIN_B\",\"peer_url\":\"https://192.168.50.3\",\"check_secs\":5,\"retry_secs\":10}"
ok "v2 was off by default; now on at both nodes, pin and key set"

echo "=== 5. A: the whole configuration (not a section list) reaches B"
want 201 2 POST /api/firewall/rules '{"name":"sync-a","action":"accept","interface":"any","protocol":"tcp","source":"any","destination":"any","port":"9876","description":"","enabled":true,"chain":"input"}'
want 201 2 POST /api/firewall/nat '{"rule_type":"SNAT","interface":"@wan","source":"192.168.60.0/24","destination":"any","target":"203.0.113.2","description":"a-nat","enabled":true}'
want 201 2 POST /api/firewall/aliases '{"name":"websrv","type":"host","entries":["10.1.1.5"]}'
want 201 2 POST /api/firewall/rules '{"name":"sync-alias","action":"drop","interface":"any","protocol":"tcp","source":"$websrv","destination":"any","port":"9878","description":"","enabled":true,"chain":"input"}'
want 200 2 PUT /api/dhcp/settings '{"backend":"dnsmasq","ra_backend":"dnsmasq"}'
want 201 2 POST /api/dhcp/pools '{"interface":"@opt1","range_start":"192.168.60.100","range_end":"192.168.60.150","lease_time":600,"domain":"lan.test"}'
want 201 2 POST /api/dns/hosts '{"hostname":"nas","domain":"home.test","address":"192.168.60.5"}'
b_has_all() {
  [ "$(db_b "select count(*) from nat_rules where name='a-nat' or comment='a-nat'")" -ge 1 ] \
  && [ "$(db_b "select count(*) from firewall_aliases where name='websrv'")" = 1 ] \
  && [ "$(db_b "select count(*) from dhcp_pools")" -ge 1 ] \
  && [ "$(db_b "select count(*) from dns_host_overrides")" -ge 1 ] \
  && N hb nft list ruleset | grep -F 'dport 9876' >/dev/null && N hb nft list ruleset | grep -F 'dport 9878' >/dev/null
}
wait_for "B holds the whole configuration" 60 b_has_all
ok "rule, NAT rule, alias (+ rule using it), DHCP pool, DNS override: all on B, B's nftables carry both rules"

echo "=== 6. local values stay local"
[ "$(db_b_all "select name,role from interfaces")" = "$B_IFACES" ] || fail "B's interfaces changed: $(db_b_all 'select name,role from interfaces')"
[ "$(db_b_all "select key,value from lan_settings where key like 'ha.%' and key not like 'ha.cfgsync.%'")" = "$B_LOCAL" ] || fail "B's ha.* keys changed"
[ "$(db_b "select value from system_config where key='general.hostname'")" = bravo-local ] || fail "A's host name reached B"
[ "$(db_b_all "select username from web_users")" = "$B_USERS" ] || fail "B's accounts changed"
if grep -q alpha-local <<<"$(db_b_all 'select value from system_config')"; then fail "alpha-local is in B's store"; fi
ok "B keeps its own interfaces, ha.* keys, host name and accounts"

echo "=== 7. generation + hash, and the self-test result the HA page shows"
has_gen() { api 3 GET /api/ha/sync/selftest >/dev/null && [ "$(jget "d['applied']['generation']")" -ge 1 ] 2>/dev/null; }
wait_for "B reports a generation" 30 has_gen
# the generation is recorded BEFORE the self-test of that apply runs: until then the answer says selftest_state=pending (not red)
st_done() { api 3 GET /api/ha/sync/selftest >/dev/null && [ "$(jget "d['selftest_state']")" != pending ]; }
wait_for "B's self-test of the applied generation has run" 30 st_done
want 200 3 GET /api/ha/sync/selftest
GEN_B=$(jget "d['applied']['generation']")
[ "$(jget "d['selftest']['ok']")" = True ] || fail "B's self-test is red: $(cat /tmp/api.out)"
[ "$(jget "d['selftest']['hash_match']")" = True ] || fail "B's hash does not match: $(cat /tmp/api.out)"
[ "$(jget "d['schema']['newest']")" -ge 2 ] || fail "B does not state its schema window"
want 200 2 GET /api/ha/sync
GEN_A=$(jget "d['v2']['source_generation']")
[ "$GEN_B" -le "$GEN_A" ] && [ "$GEN_B" -ge 1 ] || fail "generation: A $GEN_A, B $GEN_B"
# A reads B's report on a push and every 60 s: until it has read the one for A's CURRENT hash the state says "behind"
has_peer() { api 2 GET /api/ha/sync >/dev/null && [ "$(jget "d['v2']['peer_selftest_state']")" = ok ] 2>/dev/null && [ "$(jget "d['v2']['peer_selftest']['hash_match']")" = True ]; }
wait_for "A shows B's self-test of its current hash" 90 has_peer
[ "$(jget "d['v2']['peer_selftest']['applied_hash']")" = "$(jget "d['v2']['source_hash']")" ] || fail "B's applied hash is not A's source hash: $(cat /tmp/api.out)"
ok "B holds generation $GEN_B (A is at $GEN_A), hash equals A's, self-test OK; A shows the same"

echo "=== 8. the self-test runs by itself every 60 s, not only after an apply"
want 200 3 GET /api/ha/sync/selftest
T0=$(jget "d['selftest']['ts']")
timer_ran() { api 3 GET /api/ha/sync/selftest >/dev/null && [ "$(jget "d['selftest']['ts']")" -gt "$T0" ] && [ "$(jget "d['selftest']['trigger']")" = timer ]; }
wait_for "a timer self-test on B (60 s period)" 100 timer_ran
ok "no push, no click: a new self-test report (trigger timer) appeared within the 60 s period"
# an idle pair stays idle: nothing a background task records on its own (GeoIP/ASN refresh, counters) may move A's
# hash, or A would push a new generation every few minutes and overwrite what the standby holds
want 200 2 GET /api/ha/sync
[ "$(jget "d['v2']['source_generation']")" = "$GEN_A" ] || fail "A's generation moved on its own ($GEN_A -> $(jget "d['v2']['source_generation']")): a per-node value is being synced"
ok "A's generation stayed $GEN_A while nothing was configured (no per-node bookkeeping in the synced document)"

echo "=== 9. a hand change on B turns the self-test red, the next push makes it green"
want 201 3 POST /api/firewall/rules '{"name":"b-by-hand","action":"accept","interface":"any","protocol":"tcp","source":"any","destination":"any","port":"9990","description":"","enabled":true,"chain":"input"}'
red() { api 3 GET /api/ha/sync/selftest >/dev/null && [ "$(jget "d['selftest']['ok']")" = False ] && [ "$(jget "d['selftest']['hash_match']")" = False ]; }
wait_for "B's self-test turns red" 100 red
has "$(jget "[c['detail'] for c in d['selftest']['checks'] if c['name']=='configuration'][0]")" "changed after it was applied" "no reason on the red check"
red_on_a() { api 2 GET /api/ha/sync >/dev/null && [ "$(jget "d['v2']['peer_selftest']['ok']")" = False ] 2>/dev/null; }
wait_for "A shows B red" 100 red_on_a
want 200 2 POST /api/ha/sync/push
has "$(cat /tmp/api.out)" "applied" "A's forced push was not applied"
green() { api 3 GET /api/ha/sync/selftest >/dev/null && [ "$(jget "d['selftest']['ok']")" = True ] && [ "$(jget "d['selftest']['hash_match']")" = True ]; }
wait_for "B green again" 30 green
if N hb nft list ruleset | grep -F 'dport 9990' >/dev/null; then fail "the hand-made rule is still on B after the push"; fi
ok "hand change: red with the reason (shown on A too); after A's push B is green and holds A's configuration again"

echo "=== 10. refusals before anything changes: newer schema, older generation, missing role"
KEYH="Authorization: Bearer $KEY"
post_b() { N lan curl -sk -o /tmp/api.out -w '%{http_code}' -X POST -H "$KEYH" -H 'content-type: application/json' -d "$1" https://192.168.50.3/api/ha/sync/receive; }
SUM0=$(rs_sum); ROWS0=$(db_b "select (select count(*) from firewall_rules)+(select count(*) from nat_rules)+(select count(*) from lan_settings)+(select count(*) from system_config)")
HIST0=$(db_b "select count(*) from ha_sync_history")
code=$(post_b '{"source":"a","hash":"x","generation":99,"config":{"version":3,"schema":99,"whole":true,"tables":{"nat_rules":[]}}}')
[ "$code" = 409 ] || fail "a newer schema -> $code (want 409): $(cat /tmp/api.out)"
[ "$(jget "d['code']")" = schema_too_new ] || fail "no machine-readable code: $(cat /tmp/api.out)"
has "$(jget "d['error']")" "update this node first" "no reason for the newer schema"
[ "$(jget "d['supported']['newest']")" -ge 2 ] || fail "the refusal does not state the supported window"
code=$(post_b '{"source":"a","hash":"x","generation":0,"config":{"version":2,"schema":2,"whole":true,"tables":{"nat_rules":[]}}}')
[ "$code" = 409 ] && [ "$(jget "d['code']")" = generation_old ] || fail "an older generation -> $code: $(cat /tmp/api.out)"
code=$(post_b "{\"source\":\"a\",\"hash\":\"x\",\"generation\":$((GEN_A + 50)),\"config\":{\"version\":2,\"schema\":2,\"whole\":true,\"tables\":{\"nat_rules\":[{\"id\":77,\"name\":\"n\",\"nat_type\":\"dnat\",\"protocol\":\"tcp\",\"interface_in\":\"@opt9\",\"enabled\":1,\"created_at\":1,\"updated_at\":1}]}}}")
[ "$code" = 422 ] && [ "$(jget "d['code']")" = roles_missing ] || fail "a role B lacks -> $code: $(cat /tmp/api.out)"
has "$(jget "d['error']")" "@opt9" "the missing role is not named"
code=$(post_b '{"source":"a","hash":"x","generation":999,"config":{"version":2,"schema":2,"whole":true,"tables":{"web_users":[]}}}')
[ "$code" = 400 ] || [ "$code" = 422 ] || fail "a document with a local table -> $code: $(cat /tmp/api.out)"
[ "$(rs_sum)" = "$SUM0" ] || fail "B's nftables changed on a refused push"
[ "$(db_b "select (select count(*) from firewall_rules)+(select count(*) from nat_rules)+(select count(*) from lan_settings)+(select count(*) from system_config)")" = "$ROWS0" ] || fail "B's store changed on a refused push"
[ "$(db_b "select count(*) from nat_rules where id=77")" = 0 ] || fail "the refused NAT rule is in B's store"
[ "$(db_b "select count(*) from ha_sync_history")" -gt "$HIST0" ] || fail "B recorded none of the refusals"
want 200 3 POST /api/ha/sync/selftest
[ "$(jget "d['ok']")" = True ] || fail "B is red after refusing documents: $(cat /tmp/api.out)"
ok "newer schema (409 schema_too_new + window + reason), older generation, missing role @opt9, a local table: refused, B's nftables and store identical, B still green"

echo "=== 11. v2 off: a v2 document is refused, and v2 is a switch per node"
want 200 2 PUT /api/ha/sync/settings '{"push":false}'
want 200 3 PUT /api/ha/sync/settings '{"v2":false}'
code=$(post_b "{\"source\":\"a\",\"hash\":\"x\",\"generation\":$((GEN_A + 60)),\"config\":{\"version\":2,\"schema\":2,\"whole\":true,\"tables\":{}}}")
[ "$code" = 409 ] && [ "$(jget "d['code']")" = v2_off ] || fail "a v2 document to a node with v2 off -> $code: $(cat /tmp/api.out)"
want 200 3 GET /api/ha/sync
[ "$(jget "d['settings']['v2']")" = False ] || fail "v2 did not switch off"
ok "v2 off on B: a whole-configuration document is refused with the reason (v1 section sync keeps working, see ha-sync-test.sh)"

kill "$B_PID" 2>/dev/null || true
umount /t/b/ovl 2>/dev/null || true
echo "ALL HA SYNC V2 NETLAB CHECKS PASSED"
