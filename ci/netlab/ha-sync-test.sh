#!/usr/bin/env bash
# Lane G phase 2 netlab: HA configuration sync between TWO Patronus routers (run by
# `NETLAB_TEST=ha-sync-test.sh ci/netlab/lan-services.sh openrc|systemd`).
#
#   A = this container (rtr-lan 192.168.50.2): the sync SOURCE, patronus-web as user patronus,
#       applyd as root, started through OpenRC / systemd like in production
#   B = netns hb (hb0 192.168.50.3): a second complete Patronus (own store, own nftables) in a
#       private mount namespace, TARGET
#   client = netns lan, only used to reach both web UIs
#
# Proves: a firewall rule added on A appears in B's nftables; the API key never goes to a server
# whose TLS key does not match the pin; a switched-off section is untouched on B (B keeps its own
# NAT rule, A's NAT rule never arrives); a push B cannot apply (rule uses an alias that is not
# synced) is refused, undone on B (B's nftables unchanged) and reported on A with B's reason;
# a node that does not accept refuses; push and accept on one node are refused; B keeps a
# revision of what it received.
#
# Step 11 (passive standby): B is set passive (root CLI `patronus ha-sync`), A gets a DHCP pool, a DNS
# host override and a WireGuard tunnel, all of it is stored on B, and nothing of it runs on B: no
# dnsmasq / keepalived process in B's namespace, no WireGuard interface, forwarding 0, and a DHCP client
# on a segment only B sits on gets no offer; with standby off the same synced configuration runs (the
# hold was the only thing keeping it off), and back to passive it all stops again.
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

echo "=== 5. A: push-and-accept on one node is refused; a missing pin / key is refused"
want 200 2 GET /api/ha/sync
has "$(cat /tmp/api.out)" '"own_pin"' "A shows its own pin"
code=$(api 2 PUT /api/ha/sync/settings '{"push":true,"accept":true}'); [ "$code" = 400 ] || fail "push+accept -> $code"
has "$(cat /tmp/api.out)" "not both" "no reason for push+accept"
code=$(api 2 PUT /api/ha/sync/settings '{"push":true}'); [ "$code" = 400 ] || fail "push without key -> $code"
code=$(api 2 PUT /api/ha/sync/settings "{\"push\":true,\"api_key\":\"$KEY\"}"); [ "$code" = 400 ] || fail "push without pin -> $code"
has "$(cat /tmp/api.out)" "pin" "no mention of the pin"
ok "invalid sync settings are refused with the reason"

echo "=== 6. a wrong pin: the key is never sent, the failure is reported"
want 201 2 POST /api/firewall/rules '{"name":"sync-a","action":"accept","interface":"any","protocol":"tcp","source":"any","destination":"any","port":"9876","description":"","enabled":true,"chain":"input"}'
WRONG='sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
want 200 2 PUT /api/ha/sync/settings "{\"push\":true,\"api_key\":\"$KEY\",\"peer_pin\":\"$WRONG\",\"peer_url\":\"https://192.168.50.3\",\"check_secs\":5,\"retry_secs\":10}"
code=$(api 2 POST /api/ha/sync/push); [ "$code" = 502 ] || fail "push with a wrong pin -> $code: $(cat /tmp/api.out)"
has "$(cat /tmp/api.out)" "cannot reach the peer" "wrong-pin failure not reported"
[ "$(rs_sum)" = "$NB_RULES_BEFORE" ] || fail "B changed although the pin did not match"
want 200 3 GET /api/ha/sync/history
[ "$(jget 'len([r for r in d if r["direction"]=="receive"])')" = 0 ] || fail "B received something through a wrong pin"
ok "wrong pin: curl refused the connection before any data, B untouched, A recorded the failure"

echo "=== 7. the right pin: a rule added on A appears in B's nftables"
want 200 2 PUT /api/ha/sync/settings "{\"peer_pin\":\"$PIN_B\"}"
wait_for "the rule on B" 40 sh -c "ip netns exec hb nft list ruleset | grep -F 'dport 9876' >/dev/null"
# A records the push after B has answered: the rule can show on B a moment before that
has_good_push() { api 2 GET /api/ha/sync >/dev/null && grep -qF '"last_push_ok":{' /tmp/api.out; }
wait_for "A shows a good push" 20 has_good_push
want 200 3 GET /api/ha/sync/history
[ "$(jget 'len([r for r in d if r["direction"]=="receive" and r["ok"]])')" -ge 1 ] || fail "B recorded no receive"
REV=$(python3 -c "import sqlite3; print(sqlite3.connect('/t/b/var/config.db').execute(\"select count(*) from config_generations where message like '%HA sync%'\").fetchone()[0])")
[ "$REV" -ge 1 ] || fail "B kept no revision of what it received"
ok "rule sync-a: A -> B nftables over pinned HTTPS, B kept a revision"
# a second, unchanged look pushes nothing
sleep 12; want 200 3 GET /api/ha/sync/history
N1=$(jget 'len(d)'); sleep 12; want 200 3 GET /api/ha/sync/history
[ "$(jget 'len(d)')" = "$N1" ] || fail "an unchanged configuration was pushed again"
ok "unchanged configuration is not pushed again"

echo "=== 8. a switched-off section stays untouched"
want 200 2 PUT /api/ha/sync/settings '{"sections":{"nat":false}}'
want 201 3 POST /api/firewall/nat '{"rule_type":"SNAT","interface":"@wan","source":"192.168.77.0/24","destination":"any","target":"203.0.113.3","description":"b-own-nat","enabled":true}'
want 201 2 POST /api/firewall/nat '{"rule_type":"SNAT","interface":"@wan","source":"192.168.60.0/24","destination":"any","target":"203.0.113.2","description":"a-nat","enabled":true}'
want 201 2 POST /api/firewall/rules '{"name":"sync-b","action":"accept","interface":"any","protocol":"tcp","source":"any","destination":"any","port":"9877","description":"","enabled":true,"chain":"input"}'
wait_for "the second rule on B" 40 sh -c "ip netns exec hb nft list ruleset | grep -F 'dport 9877' >/dev/null"
RS=$(N hb nft list ruleset)
has "$RS" "192.168.77.0/24" "B lost its own NAT rule"
if grep -qF "192.168.60.0/24" <<<"$RS"; then fail "A's NAT rule reached B although the nat section is off"; fi
ok "nat off: B keeps its own NAT rule, A's NAT rule never arrives, the firewall section still syncs"

echo "=== 9. a push B cannot apply is refused, undone on B and reported on A"
# aliases sync by default: switch that section off so the rule below names an alias B does not have.
# A DROP rule that cannot be rendered aborts the apply (an accept rule would be skipped, fail-closed,
# and the apply would still succeed), so the refusal is the proof here.
want 200 2 PUT /api/ha/sync/settings '{"sections":{"aliases":false}}'
want 201 2 POST /api/firewall/aliases '{"name":"websrv","type":"host","entries":["10.1.1.5"]}'
want 201 2 POST /api/firewall/rules '{"name":"sync-alias","action":"drop","interface":"any","protocol":"tcp","source":"$websrv","destination":"any","port":"9878","description":"","enabled":true,"chain":"input"}'
before=$(rs_sum)
has_fail() { api 2 GET /api/ha/sync >/dev/null && grep -q '"last_push":{[^}]*"ok":false' /tmp/api.out; }
wait_for "A reports the failed push" 40 has_fail
has "$(cat /tmp/api.out)" "websrv" "A does not show B's reason"
[ "$(rs_sum)" = "$before" ] || fail "B's nftables changed although its apply was refused"
if N hb nft list ruleset | grep -F 'dport 9878' >/dev/null; then fail "the refused rule is live on B"; fi
want 200 3 GET /api/ha
want 200 3 GET /api/ha/sync
has "$(cat /tmp/api.out)" '"last_receive":{' "B recorded nothing"
ok "refused push: B undid it (nftables identical), A shows the failure with B's reason (unknown alias)"
want 200 2 PUT /api/ha/sync/settings '{"sections":{"aliases":true}}'
wait_for "the alias rule on B once aliases sync too" 40 sh -c "ip netns exec hb nft list ruleset | grep -F 'dport 9878' >/dev/null"
ok "with the aliases section on the same rule syncs"

echo "=== 10. a node that does not accept refuses"
want 200 2 PUT /api/ha/sync/settings '{"push":false}'
want 200 3 PUT /api/ha/sync/settings '{"accept":false}'
code=$(N lan curl -sk -o /tmp/api.out -w '%{http_code}' -X POST -H "Authorization: Bearer $KEY" -H 'content-type: application/json' -d '{"source":"x","config":{}}' https://192.168.50.3/api/ha/sync/receive)
[ "$code" = 403 ] || fail "B accepted a push with accept off -> $code: $(cat /tmp/api.out)"
has "$(cat /tmp/api.out)" "does not accept" "no reason"
ok "accept off: HTTP 403 with the reason"

echo "=== 11. passive standby: B receives and stores the configuration but serves nothing"
# Setup through the root CLI (no web login): B makes the operator key, A takes it on stdin.
# B's CLI runs inside B's namespaces (nsenter into its web process) with B's service shims.
BX() { nsenter -t "$B_PID" -m -n env PATH="/t/b/bin:$PATH" "$@"; }
# a process that exits while ps looks makes ps fail: the list is still what was seen
hb_procs() { ip netns pids hb 2>/dev/null | xargs -r ps -o comm= -p 2>/dev/null | sort -u | tr '\n' ' ' || true; }
# dnsmasq drops to an unprivileged user after it starts, which hides its namespace link from `ip netns
# pids`: it is looked for by its DHCP socket in hb and by the pid file of B's service shim as well
hb_has_proc() {
  local p s
  p=$(hb_procs); grep -qw -- "$1" <<<"$p" && return 0
  if [ "$1" = dnsmasq ]; then
    s=$(N hb ss -lunH 2>/dev/null || true); grep -q ':67 ' <<<"$s" && return 0
    [ -f /t/b/svc/dnsmasq.pid ] && kill -0 "$(cat /t/b/svc/dnsmasq.pid)" 2>/dev/null && return 0
  fi
  return 1
}
hb_no_proc() { ! hb_has_proc "$1"; }
hb_has_wg() { [ -n "$(N hb ip -o link show type wireguard 2>/dev/null)" ]; }
hb_no_wg() { ! hb_has_wg; }
db_count() { python3 -c "import sqlite3,sys; print(sqlite3.connect('/t/b/var/config.db').execute(sys.argv[1]).fetchone()[0])" "$1"; }
b_receives() { python3 -c "import sqlite3; print(sqlite3.connect('/t/b/var/config.db').execute(\"select count(*) from ha_sync_history where direction='receive' and ok=1\").fetchone()[0])"; }
fwd() { N hb cat /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding | tr '\n' ' '; }

# 11.1 a segment only B sits on (a client there can only ever be answered by B), an OPT1 on both
ip netns add sw2; ip netns add cl2
ip link add hb1 netns hb type veth peer name sw2-b netns sw2
ip link add cl2-eth netns cl2 type veth peer name sw2-c netns sw2
N sw2 ip link add br1 type bridge
for p in sw2-b sw2-c; do N sw2 ip link set $p master br1; N sw2 ip link set $p up; done
N sw2 ip link set br1 up
N cl2 ip link set lo up; N cl2 ip link set cl2-eth up; N hb ip link set hb1 up
ip link add rtr-opt1 type dummy; ip link set rtr-opt1 up
want 200 2 PUT /api/interfaces/rtr-opt1 '{"role":"opt1","ipv4_mode":"static","ipv4":["192.168.60.2/24"]}'
want 200 3 PUT /api/interfaces/hb1 '{"role":"opt1","ipv4_mode":"static","ipv4":["192.168.60.3/24"]}'
# B is an HA member with a virtual IP (member-specific: never synced)
want 201 3 POST /api/ha/vips '{"name":"b-gw","interface":"@lan","address":"192.168.50.254/24"}'
want 200 3 PUT /api/ha/settings '{"enabled":true,"priority":100}'
wait_for "keepalived on B" 20 hb_has_proc keepalived
ok "B: OPT1 segment with a client only B reaches, HA member with a VIP, keepalived running in B's namespace"

# 11.2 the pair through the CLI
KEY2=$(BX patronus ha-sync make-key --name ha-sync-cli)
case "$KEY2" in pat_*|*_*) ;; *) fail "make-key printed no token: $KEY2" ;; esac
[ "$(wc -l <<<"$KEY2")" = 1 ] || fail "make-key printed more than the token"
BX patronus ha-sync accept on >/dev/null
BX patronus ha-sync standby passive >/dev/null
BXS=$(BX patronus ha-sync status --json)
has "$BXS" '"standby": "passive"' "B status does not show passive"
has "$BXS" '"accept": true' "B status does not show accept"
patronus ha-sync peer --url https://192.168.50.3 --pin "$PIN_B" --key-stdin <<<"$KEY2" >/dev/null
if patronus ha-sync peer --url https://192.168.50.3 --pin "$PIN_B" --key "$KEY2" >/dev/null 2>&1; then fail "the key was accepted on the command line"; fi
patronus ha-sync push on >/dev/null
AS=$(patronus ha-sync status --json)
has "$AS" '"push": true' "A status does not show push"
if grep -qF "$KEY2" <<<"$AS"; then fail "status printed the API key"; fi
DRY=$(patronus ha-sync push-now --dry-run)
has "$DRY" "sections:" "dry run lists no sections"
has "$DRY" "hash:" "dry run prints no hash"
code=$(api 3 PUT /api/ha/sync/settings '{"push":true}'); [ "$code" = 400 ] || fail "a passive standby may become a sync source -> $code"
has "$(cat /tmp/api.out)" "passive standby" "no reason for passive + push"
ok "CLI: B made the key, accepts, is passive; A took the key on stdin, pushes; status hides the key; dry run shows the plan; passive + push refused"

# 11.3 what the standby is held from
wait_for "keepalived held on B" 30 hb_no_proc keepalived
[ "$(fwd)" = "0 0 " ] || fail "a passive B forwards: $(fwd)"
ok "B is passive: keepalived stopped, forwarding 0 0"

# 11.4 A gets DHCP (on OPT1), a DNS host override and a WireGuard tunnel; they sync to B
want 200 2 PUT /api/dhcp/settings '{"backend":"dnsmasq","ra_backend":"dnsmasq"}'
want 200 2 PUT /api/dns/settings '{"mode":"forwarder"}'
want 201 2 POST /api/dhcp/pools '{"interface":"@opt1","range_start":"192.168.60.100","range_end":"192.168.60.150","lease_time":600,"domain":"lan.test"}'
want 201 2 POST /api/dns/hosts '{"hostname":"nas","domain":"home.test","address":"192.168.60.5"}'
want 201 2 POST /api/vpn/wireguard/tunnels '{"addresses":"10.98.0.1/24","endpoint":"203.0.113.2"}'
# the OPT1 clients need the DHCP port open on the firewall (a firewall rule: it syncs, and B keeps it while passive)
want 201 2 POST /api/firewall/rules '{"name":"dhcp-opt1","action":"accept","interface":"@opt1","protocol":"udp","source":"any","destination":"any","port":"67","description":"","enabled":true,"chain":"input"}'
# the OPT1 clients need the DHCP port open on the firewall (a firewall rule: it syncs, and B keeps it while passive)
want 201 2 POST /api/firewall/rules '{"name":"dhcp-opt1","action":"accept","interface":"@opt1","protocol":"udp","source":"any","destination":"any","port":"67","description":"","enabled":true,"chain":"input"}'
R0=$(b_receives)
patronus ha-sync push-now >/dev/null || fail "push-now failed"
wait_for "the DHCP pool in B's store" 40 sh -c "[ \"\$(python3 -c \"import sqlite3; print(sqlite3.connect('/t/b/var/config.db').execute('select count(*) from dhcp_pools').fetchone()[0])\")\" -ge 1 ]"
[ "$(db_count 'select count(*) from dns_host_overrides')" -ge 1 ] || fail "the DNS host override did not reach B's store"
[ "$(db_count 'select count(*) from wg_interfaces')" -ge 1 ] || fail "the WireGuard tunnel did not reach B's store"
[ "$(db_count "select count(*) from lan_settings where key='dhcp.backend' and value='dnsmasq'")" = 1 ] || fail "dhcp.backend did not reach B"
[ "$(db_count "select value from lan_settings where key='ha.standby'" | head -1)" = passive ] || fail "the sync touched B's own ha.standby"
[ "$(b_receives)" -gt "$R0" ] || fail "B's sync history shows no good receive"
ok "dhcp pool, DNS host override, WireGuard tunnel and dhcp/dns settings are in B's store; B's history shows the receive; ha.standby untouched"

# 11.5 ... and nothing of it runs on B
sleep 3
hb_no_proc dnsmasq || fail "dnsmasq runs in B's namespace while passive: $(hb_procs)"
hb_no_proc keepalived || fail "keepalived runs on a passive B: $(hb_procs)"
hb_no_wg || fail "a WireGuard interface exists on a passive B"
[ "$(fwd)" = "0 0 " ] || fail "a passive B forwards: $(fwd)"
if grep -q dhcp-range /t/b/ovl/up/dnsmasq.conf 2>/dev/null; then fail "B's dnsmasq.conf serves DHCP while passive"; fi
N cl2 dhcpcd -4 -1 -L -t 8 --nohook resolv.conf cl2-eth >/t/dhcpcd-cl2-held.log 2>&1 && { cat /t/dhcpcd-cl2-held.log; fail "a client got a DHCP lease from a passive B"; }
N cl2 dhcpcd -x cl2-eth >/dev/null 2>&1 || true
[ -z "$(N cl2 ip -4 -o addr show dev cl2-eth)" ] || fail "the probe client has an address"
ok "passive B: no dnsmasq, no keepalived, no WireGuard interface, forwarding 0, and a DHCP client on B's own segment gets no offer"

# 11.6 standby off: the same synced configuration now runs on B (the hold was the only thing)
want 200 3 PUT /api/ha/settings '{"standby":"off"}'
wait_for "WireGuard on B" 30 hb_has_wg
wait_for "dnsmasq on B" 30 hb_has_proc dnsmasq
wait_for "keepalived on B" 30 hb_has_proc keepalived
[ "$(fwd)" = "1 1 " ] || fail "B does not forward after leaving passive: $(fwd)"
grep -q dhcp-range /t/b/ovl/up/dnsmasq.conf || fail "B's dnsmasq.conf has no DHCP range after leaving passive"
N cl2 dhcpcd -4 -1 -L -t 40 --nohook resolv.conf cl2-eth >/t/dhcpcd-cl2-live.log 2>&1 || { cat /t/dhcpcd-cl2-live.log; fail "no DHCP lease from B after leaving passive"; }
LEASE=$(N cl2 ip -4 -o addr show dev cl2-eth)
has "$LEASE" "192.168.60." "the client's lease is not from the synced pool: $LEASE"
N cl2 dhcpcd -x cl2-eth >/dev/null 2>&1 || true
N cl2 ip addr flush dev cl2-eth
ok "standby off: the synced WireGuard tunnel, dnsmasq (DHCP offer from the synced pool), keepalived and forwarding come up on B"

# 11.7 and back to passive: it all stops again
want 200 3 PUT /api/ha/settings '{"standby":"passive"}'
wait_for "WireGuard gone on B" 30 hb_no_wg
wait_for "dnsmasq gone on B" 30 hb_no_proc dnsmasq
wait_for "keepalived gone on B" 30 hb_no_proc keepalived
[ "$(fwd)" = "0 0 " ] || fail "a passive B forwards again: $(fwd)"
N cl2 dhcpcd -4 -1 -L -t 8 --nohook resolv.conf cl2-eth >/t/dhcpcd-cl2-held2.log 2>&1 && fail "a client got a DHCP lease from B after it went passive again"
N cl2 dhcpcd -x cl2-eth >/dev/null 2>&1 || true
[ "$(db_count 'select count(*) from dhcp_pools')" -ge 1 ] || fail "going passive removed B's stored configuration"
ok "back to passive: WireGuard, dnsmasq, keepalived stopped, forwarding 0, no offers; the stored configuration is intact"

for p in /t/b/svc/*.pid; do [ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null || true; done

kill "$B_PID" 2>/dev/null || true
umount /t/b/ovl 2>/dev/null || true
echo "ALL HA SYNC NETLAB CHECKS PASSED"
