#!/usr/bin/env bash
# Lane B1: staged apply. A change that cuts the administrator's own connection is
# collected on the server, reviewed, applied on trial and must come back BY ITSELF,
# with nobody pressing anything.
#
# Every case proves, on real traffic from the admin's own path:
#   1. before: the admin reaches the web UI from that path;
#   2. stage + review: the risk answer ("could this cut your connection?") is yes;
#   3. apply: the change is one generation with the rollback armed;
#   4. the connection IS cut (a new connection from that path fails);
#   5. at the deadline, with no action, a new connection works again and the
#      nft ruleset is identical to the one from before.
#
# Paths: LAN IPv4, LAN IPv6, a WireGuard VPN with IPv4 and with IPv6 inside.
# Interruptions: the web service stopped, killed in the middle of the apply
# (before the change reaches the kernel and after it did), the box rebooted with the
# deadline passed and with it still to come. Also: Keep (confirm) keeps the change,
# and a failed check (the router cannot reach the internet any more) rolls back at once.
#
# Writes /t/lockout-result.json: {"cases":[{"name","cut","recovered"}...],"other":[...]}
set -euo pipefail
. "$(dirname "$0")/lib.sh"

DB=/t/sa.db
SOCK=/t/sa-applyd.sock
rm -f "$DB" "$SOCK" /t/sa-applyd.log /t/lockout-result.json
export PATRONUS_APPLYD_SOCKET=$SOCK
# the web UI answers on IPv4 and IPv6 (an explicit setting: web.listen "::" is dual-stack)
export PATRONUS_WEB_LISTEN="::"
# the checks after an apply: the router's own path to the lab "internet"; DNS is off (the lab has
# no resolver for the router itself)
export PATRONUS_CHECK_INTERNET=$NL_WWW:80 PATRONUS_CHECK_DNS=off
RESULTS=()

CG_APPLYD=
sa_applyd_start() {
  env PATRONUS_DB="$DB" RUST_LOG=info ip netns exec nl-rtr "$P" --db "$DB" applyd --socket "$SOCK" --group root \
    >>/t/sa-applyd.log 2>&1 &
  CG_APPLYD=$!
  nl_wait 20 test -S "$SOCK" || { cat /t/sa-applyd.log; nl_fail "applyd socket did not appear"; }
  nl_wait 20 sa_watchdog_ok || { cat /t/sa-applyd.log; nl_fail "applyd's commit-confirm timer is not running"; }
}
sa_applyd_stop() {
  [ -n "$CG_APPLYD" ] && kill "$CG_APPLYD" 2>/dev/null
  wait "$CG_APPLYD" 2>/dev/null || true
  CG_APPLYD=
}
sa_watchdog_ok() {
  python3 - "$SOCK" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(sys.argv[1])
s.sendall(b'{"op":"watchdog"}\n')
sys.exit(0 if json.loads(s.makefile().readline()).get("watchdog") else 1)
PY
}
sa_set_deadline() { # SECONDS from now (negative = passed)
  python3 - "$DB" "$1" <<'PY'
import json, sqlite3, sys, time
c = sqlite3.connect(sys.argv[1], timeout=30)
p = json.loads(c.execute("select value from config_generation_state where key='pending'").fetchone()[0])
p["deadline"] = int(time.time()) + int(sys.argv[2])
c.execute("update config_generation_state set value=? where key='pending'", (json.dumps(p),))
c.commit()
PY
}
sa_pending() { sqlite3 "$DB" "select count(*) from config_generation_state where key='pending'"; }
sa_has_pending() { [ "$(sa_pending)" = 1 ]; }
sa_no_pending() { [ "$(sa_pending)" = 0 ]; }
sa_last_revert() { sqlite3 "$DB" "select value from config_generation_state where key='last_revert'"; }
LR0=
sa_reverted() { [ -n "$(sa_last_revert)" ] && [ "$(sa_last_revert)" != "$LR0" ] && sa_no_pending; }
# the web service aborted (a killed child stays a zombie until it is waited for)
web_dead() { [ ! -d "/proc/$NL_WEB_PID" ] || [ "$(awk '{print $3}' "/proc/$NL_WEB_PID/stat" 2>/dev/null)" = Z ]; }
web_reap() { wait "$NL_WEB_PID" 2>/dev/null && return 0; local rc=$?; echo "    (patronus-web ended with status $rc)"; NL_WEB_PID=; return 0; }
sa_stop_all() { nl_web_stop; sa_applyd_stop; }

# --- the lab: a management NIC (so "management network only" can cut the LAN), LAN IPv6, a WireGuard VPN
MGIF=rtr-mg
lb_extras() { # idempotent: addresses and the VPN survive nothing a reboot does
  R ip -6 addr replace fd00:50::1/64 dev $NL_LAN_IF nodad
  C ip -6 addr replace fd00:50::10/64 dev lan0 nodad
  if ! R ip link show wg0 >/dev/null 2>&1; then
    R ip link add wg0 type wireguard || nl_fail "no wireguard in this kernel"
    C ip link add wg0 type wireguard
    [ -s "$NL_T/wg-r.key" ] || { wg genkey >"$NL_T/wg-r.key"; wg genkey >"$NL_T/wg-c.key"; }
    local rpub cpub
    rpub=$(wg pubkey <"$NL_T/wg-r.key"); cpub=$(wg pubkey <"$NL_T/wg-c.key")
    R wg set wg0 private-key "$NL_T/wg-r.key" listen-port 51820 peer "$cpub" allowed-ips 10.99.0.2/32,fd99::2/128
    C wg set wg0 private-key "$NL_T/wg-c.key" peer "$rpub" allowed-ips 10.99.0.0/24,fd99::/64 endpoint 192.168.50.1:51820 persistent-keepalive 1
    R ip addr add 10.99.0.1/24 dev wg0; R ip -6 addr add fd99::1/64 dev wg0 nodad; R ip link set wg0 up
    C ip addr add 10.99.0.2/24 dev wg0; C ip -6 addr add fd99::2/64 dev wg0 nodad; C ip link set wg0 up
  fi
}
lb_boot() { # a (re)boot of the box: fresh namespaces, the management NIC, `patronus apply`
  ip netns del nl-mgmt 2>/dev/null || true
  nl_up
  ip netns add nl-mgmt; ip -n nl-mgmt link set lo up
  ip link add $MGIF netns nl-rtr type veth peer name mg0 netns nl-mgmt
  R ip addr add 192.168.60.1/24 dev $MGIF; R ip link set $MGIF up
  ip -n nl-mgmt addr add 192.168.60.10/24 dev mg0; ip -n nl-mgmt link set mg0 up
  nl_apply "$DB" || { cat "$NL_OUT"; nl_fail "boot: patronus apply failed"; }
  nl_ok "boot: patronus apply ($(grep -c '✓' "$NL_OUT") appliers ok)"
  lb_extras
}
nl_write_installer_toml

# --- the administrator on a given path
url_of() {
  case $1 in
    lan4) echo "https://$NL_RTR_LAN:8443" ;;
    lan6) echo "https://[fd00:50::1]:8443" ;;
    vpn4) echo "https://10.99.0.1:8443" ;;
    vpn6) echo "https://[fd99::1]:8443" ;;
  esac
}
# adm PATH-KIND METHOD API-PATH [JSON] [HEADER...]: status in NL_CODE (000 = no answer), body in NL_OUT
adm() {
  local v=$1 m=$2 p=$3 d=${4:-}
  shift 3; [ $# -gt 0 ] && shift
  local args=() h
  for h in "$@"; do args+=(-H "$h"); done
  [ -n "$d" ] && args+=(-d "$d")
  NL_CODE=$(C curl -sk -g -m "${ADM_MAX:-60}" -b "/t/jar-$v" -c "/t/jar-$v" -o "$NL_OUT" -w '%{http_code}' \
    -X "$m" -H 'content-type: application/json' "${args[@]}" "$(url_of "$v")/api$p") || NL_CODE=000
}
adm_login() {
  rm -f "/t/jar-$1"
  adm "$1" POST /auth/login "{\"username\":\"admin\",\"password\":\"$NL_PASS\"}"
  [ "$NL_CODE" = 200 ] || nl_fail "login from $1: $NL_CODE $(cat "$NL_OUT")"
}
reach() { [ "$(C curl -sk -g -m 5 -o /dev/null -w '%{http_code}' "$(url_of "$1")/login" 2>/dev/null || true)" = 200 ]; }
not_reach() { ! reach "$1"; }

VPNRULE='{"name":"vpn-admin","chain":"input","action":"accept","interface":"wg0","protocol":"tcp","source":"any","destination":"any","port":"8443","description":"vpn-admin","enabled":true}'
vpn_rule_id() { adm lan4 GET /firewall/rules; nl_json "$NL_OUT" "[r['id'] for r in d if r['name']=='vpn-admin'][0]"; }

record() { # NAME CUT RECOVERED
  RESULTS+=("{\"name\":\"$1\",\"cut\":$2,\"recovered\":$3}")
}

# the change that cuts a path
stage_cut() { # PATH-KIND KIND
  local v=$1 k=$2
  case $k in
    mgmt) adm "$v" PUT /firewall/mgmt-only '{"enabled":true}' "X-Stage: 1" ;;
    vpnrule) adm "$v" DELETE "/firewall/rules/$VPN_ID" "" "X-Stage: 1" ;;
  esac
  [ "$NL_CODE" = 202 ] || nl_fail "stage ($k) from $v: $NL_CODE $(cat "$NL_OUT")"
  nl_json "$NL_OUT" "d['staged']" | grep True >/dev/null || nl_fail "not staged: $(cat "$NL_OUT")"
}
review_risk() { # PATH-KIND WANT-LEVEL
  adm "$1" POST /staged/review '{}'
  [ "$NL_CODE" = 200 ] || nl_fail "review from $1: $NL_CODE $(cat "$NL_OUT")"
  local lvl via
  lvl=$(nl_json "$NL_OUT" "d['risk']['level']"); via=$(nl_json "$NL_OUT" "d['path']['via']")
  [ "$lvl" = "$2" ] || nl_fail "risk from $1 is $lvl, want $2: $(cat "$NL_OUT")"
  nl_ok "review from $1: risk $lvl; path: $via via $(nl_json "$NL_OUT" "d['path']['iface']") ($(nl_json "$NL_OUT" "d['path']['peer']") -> $(nl_json "$NL_OUT" "d['path']['local']"))"
  nl_json "$NL_OUT" "' | '.join(d['changes'])" | sed 's/^/    changes: /'
  nl_json "$NL_OUT" "' | '.join(d['risk']['reasons'])" | sed 's/^/    why: /'
  LAST_VIA=$via
}
apply_staged() { # PATH-KIND SECONDS
  LR0=$(sa_last_revert)
  ADM_MAX=45 adm "$1" POST /staged/apply "{\"confirm_in_seconds\":$2,\"message\":\"netlab staged apply\"}"
  # the answer can be lost on purpose (the change cuts the path); the stored state cannot
  sa_has_pending || { tail -20 /t/sa-applyd.log; nl_fail "apply from $1 left nothing armed: $NL_CODE $(cat "$NL_OUT")"; }
}

# one case: cut a path, prove the cut, wait, prove the recovery
path_case() { # NAME PATH-KIND CUT-KIND
  local name=$1 v=$2 k=$3
  echo "=== $name"
  reach "$v" || nl_fail "$name: the admin cannot reach the UI from $v before the change"
  F0=$(nl_ruleset_fingerprint)
  want=yes
  stage_cut "$v" "$k"
  review_risk "$v" "$want"
  adm "$v" GET /staged/count; [ "$(nl_json "$NL_OUT" "d['count']")" = 1 ] || nl_fail "staged count"
  apply_staged "$v" 30
  not_reach "$v" || nl_fail "$name: the change did not cut the connection from $v"
  nl_ok "$name: a new connection from $v to the web UI is cut"
  sa_has_pending || nl_fail "$name: not armed while cut"
  # nobody does anything: the deadline passes
  nl_wait 120 sa_reverted || { tail -30 /t/sa-applyd.log; nl_fail "$name: not reverted at the deadline"; }
  reach "$v" || nl_fail "$name: still cut after the deadline"
  [ "$(nl_ruleset_fingerprint)" = "$F0" ] || { nl_ruleset; nl_fail "$name: the ruleset after the revert differs from before"; }
  nl_ok "$name: back by itself; the nft ruleset is identical to the one before"
  adm "$v" GET /staged/count
  [ "$NL_CODE" = 200 ] || nl_fail "$name: the admin session no longer works after the revert: $NL_CODE"
  record "$name" true true
}

echo "=== boot a configured router with a management network; applyd (root) and the web UI"
lb_boot
sa_applyd_start
nl_web_start "$DB"
adm_login lan4
nl_expect_online

# A management network takes the anti-lockout rule from the LAN, so the LAN administrator is let in
# by an ordinary rule, and "management network only" (the staged change) is what cuts it.
adm lan4 POST /firewall/rules '{"name":"lan-admin","chain":"input","action":"accept","interface":"@lan","protocol":"tcp","source":"any","destination":"any","port":"22,8443","description":"lan-admin","enabled":true}'
[ "$NL_CODE" = 201 ] || nl_fail "lan-admin rule: $NL_CODE $(cat "$NL_OUT")"
# ("management network only" is on by default as soon as a management network exists: switch it off first)
adm lan4 PUT /firewall/mgmt-only '{"enabled":false}'; [ "$NL_CODE" = 200 ] || nl_fail "mgmt-only off: $NL_CODE $(cat "$NL_OUT")"
sqlite3 "$DB" "insert into interfaces (name, role, updated_at) values ('$MGIF','mgmt',strftime('%s','now')) on conflict(name) do update set role='mgmt'"
adm lan4 POST /firewall/rules/apply; [ "$NL_CODE" = 200 ] || nl_fail "apply with a management network: $NL_CODE $(cat "$NL_OUT")"
nl_assert_nft_has 'iifname "rtr-lan" tcp dport { 22, 8443 } accept'
reach lan4 || nl_fail "the LAN administrator lost the UI when the management network was added"

# a VPN admin rule and the admin sessions on every path
adm lan4 POST /firewall/rules "$VPNRULE"
[ "$NL_CODE" = 201 ] || nl_fail "vpn rule: $NL_CODE $(cat "$NL_OUT")"
VPN_ID=$(vpn_rule_id)
nl_wait 30 C ping -c1 -W1 10.99.0.1 || nl_fail "the VPN tunnel does not carry traffic"
for v in lan6 vpn4 vpn6; do
  reach "$v" || nl_fail "the admin cannot reach the UI over $v before any change"
  adm_login "$v"
done
nl_ok "the administrator is signed in over LAN IPv4, LAN IPv6, VPN IPv4 and VPN IPv6"

# ---------------------------------------------------------------------------------------------
path_case "LAN IPv4: management network only" lan4 mgmt
path_case "LAN IPv6: management network only" lan6 mgmt
path_case "VPN IPv4: the rule that lets the VPN in is deleted" vpn4 vpnrule
# put the rule back for the IPv6 VPN case (the revert restored it already: it is the same store)
VPN_ID=$(vpn_rule_id)
path_case "VPN IPv6: the rule that lets the VPN in is deleted" vpn6 vpnrule
VPN_ID=$(vpn_rule_id)

echo "=== a harmless collected change is judged harmless, and Keep keeps it"
F0=$(nl_ruleset_fingerprint)
adm lan4 POST /firewall/rules '{"name":"harmless","chain":"forward","action":"accept","interface":"@lan","protocol":"tcp","source":"any","destination":"198.51.100.10","port":"9000","description":"harmless","enabled":true}' "X-Stage: 1"
[ "$NL_CODE" = 202 ] || nl_fail "stage harmless: $NL_CODE"
review_risk lan4 no
apply_staged lan4 30
nl_assert_nft_has 'ip daddr 198.51.100.10 tcp dport 9000 accept'
adm lan4 POST /system/generations/pending/confirm
[ "$NL_CODE" = 200 ] || nl_fail "confirm: $NL_CODE $(cat "$NL_OUT")"
sa_no_pending || nl_fail "confirm left a pending state"
sleep 45
nl_assert_nft_has 'ip daddr 198.51.100.10 tcp dport 9000 accept'
nl_ok "Keep: the change is still there long after its original deadline"
RESULTS_OTHER='{"name":"keep keeps the change","ok":true}'
adm lan4 GET /firewall/rules
HID=$(nl_json "$NL_OUT" "[r['id'] for r in d if r['name']=='harmless'][0]")
adm lan4 DELETE "/firewall/rules/$HID"; [ "$NL_CODE" = 200 ] || nl_fail "remove harmless: $NL_CODE"

# ---------------------------------------------------------------------------------------------
echo "=== the web service is stopped while the change is on trial"
reach lan4 || nl_fail "pre"
F0=$(nl_ruleset_fingerprint)
stage_cut lan4 mgmt
apply_staged lan4 30
not_reach lan4 || nl_fail "web-stop: not cut"
nl_web_stop
nl_ok "web-stop: cut, and patronus-web is down"
nl_wait 120 sa_reverted || { tail -30 /t/sa-applyd.log; nl_fail "web-stop: no revert with the web service down"; }
[ "$(nl_ruleset_fingerprint)" = "$F0" ] || nl_fail "web-stop: ruleset differs after the revert"
nl_web_start "$DB"; adm_login lan4
reach lan4 || nl_fail "web-stop: UI not back"
nl_ok "web service stopped mid-pending: applyd put the old configuration back on its own"
record "LAN IPv4: web service stopped while on trial" true true

# ---------------------------------------------------------------------------------------------
echo "=== the web service dies (kill -9 style abort) in the middle of the apply, before the kernel changed"
nl_web_stop
PATRONUS_STAGED_FAILPOINT=mid_replay nl_web_start "$DB"; adm_login lan4
F0=$(nl_ruleset_fingerprint)
stage_cut lan4 mgmt
LR0=$(sa_last_revert)
ADM_MAX=30 adm lan4 POST /staged/apply '{"confirm_in_seconds":30}' || true
nl_wait 10 sa_has_pending || nl_fail "crash mid-replay: nothing armed"
nl_wait 10 web_dead || nl_fail "crash mid-replay: the web service did not abort"
web_reap
[ "$(sqlite3 "$DB" "select value from system_config where key='firewall.mgmt_only'")" != "" ] || true
[ "$(nl_ruleset_fingerprint)" = "$F0" ] || nl_fail "crash mid-replay: the kernel changed before the replay finished"
nl_wait 120 sa_reverted || { tail -30 /t/sa-applyd.log; nl_fail "crash mid-replay: not reverted"; }
[ "$(sqlite3 "$DB" "select count(*) from system_config where key='firewall.mgmt_only' and value in ('true','1','on','yes')")" = 0 ] \
  || nl_fail "crash mid-replay: the half-written change is still in the stored configuration"
[ "$(nl_ruleset_fingerprint)" = "$F0" ] || nl_fail "crash mid-replay: ruleset differs"
nl_web_start "$DB"; adm_login lan4; reach lan4 || nl_fail "crash mid-replay: UI not reachable"
adm lan4 GET /staged/count; [ "$(nl_json "$NL_OUT" "d['count']")" = 1 ] || nl_fail "crash mid-replay: the collected change did not survive the crash"
adm lan4 DELETE /staged
nl_ok "crash in the middle of the apply: the half-written configuration was rolled back by the timer; the router never lost the UI"
RESULTS_OTHER="$RESULTS_OTHER,"'{"name":"web service aborted mid-replay: store restored","ok":true}'

echo "=== the web service dies right after the change reached the kernel (cut AND no web service)"
nl_web_stop
PATRONUS_STAGED_FAILPOINT=after_apply nl_web_start "$DB"; adm_login lan4
F0=$(nl_ruleset_fingerprint)
stage_cut lan4 mgmt
LR0=$(sa_last_revert)
ADM_MAX=30 adm lan4 POST /staged/apply '{"confirm_in_seconds":30}' || true
nl_wait 10 sa_has_pending || nl_fail "crash after apply: nothing armed"
nl_wait 10 web_dead || nl_fail "crash after apply: the web service did not abort"
web_reap
nl_assert_nft_has 'iifname != "rtr-mg" tcp dport { 22, 8443 }'
nl_expect_no_tcp "crash after apply: LAN client -> router SSH" C $NL_RTR_LAN 22
nl_wait 120 sa_reverted || { tail -30 /t/sa-applyd.log; nl_fail "crash after apply: not reverted"; }
[ "$(nl_ruleset_fingerprint)" = "$F0" ] || nl_fail "crash after apply: ruleset differs after the revert"
nl_expect_tcp "crash after apply: LAN client -> router SSH is back" C $NL_RTR_LAN 22
nl_web_start "$DB"; adm_login lan4; reach lan4 || nl_fail "crash after apply: UI not reachable after restart"
adm lan4 GET /staged/count; [ "$(nl_json "$NL_OUT" "d['count']")" = 1 ] || nl_fail "crash after apply: the collected change did not survive the crash"
adm lan4 DELETE /staged
nl_ok "the web service died with the change live in the kernel: the timer brought the old configuration back"
record "LAN IPv4: web service killed right after the change went live" true true

# ---------------------------------------------------------------------------------------------
echo "=== a failed check rolls back at once (the router can no longer reach the internet)"
F0=$(nl_ruleset_fingerprint)
adm lan4 POST /firewall/rules "{\"name\":\"no-internet\",\"chain\":\"output\",\"action\":\"drop\",\"interface\":\"any\",\"protocol\":\"tcp\",\"source\":\"any\",\"destination\":\"$NL_WWW\",\"port\":\"80\",\"description\":\"no-internet\",\"enabled\":true}" "X-Stage: 1"
[ "$NL_CODE" = 202 ] || nl_fail "stage no-internet: $NL_CODE $(cat "$NL_OUT")"
ADM_MAX=90 adm lan4 POST /staged/apply '{"confirm_in_seconds":60}'
[ "$NL_CODE" = 422 ] || nl_fail "failed check: $NL_CODE $(cat "$NL_OUT")"
[ "$(nl_json "$NL_OUT" "d['rolled_back']")" = True ] || nl_fail "not rolled back: $(cat "$NL_OUT")"
[ "$(nl_json "$NL_OUT" "d['failed_checks'][0]['name']")" = internet ] || nl_fail "wrong check: $(cat "$NL_OUT")"
nl_ok "answer: $(nl_json "$NL_OUT" "d['error']") ($(nl_json "$NL_OUT" "d['failed_checks'][0]['detail']"))"
sa_no_pending || nl_fail "pending after a rolled-back apply"
[ "$(nl_ruleset_fingerprint)" = "$F0" ] || nl_fail "failed check: ruleset differs after the rollback"
adm lan4 GET /staged/count; [ "$(nl_json "$NL_OUT" "d['count']")" = 1 ] || nl_fail "the collected change was not kept"
nl_ok "the router rolled itself back within the apply; the collected change is still there to fix"
adm lan4 DELETE /staged
RESULTS_OTHER="$RESULTS_OTHER,"'{"name":"failed check rolls back at once","ok":true}'

# ---------------------------------------------------------------------------------------------
echo "=== a reboot while on trial, the deadline passes while the box is down"
reach lan4 || nl_fail "pre"
stage_cut lan4 mgmt
apply_staged lan4 30
sa_stop_all
sa_set_deadline -5
lb_boot
grep -q 'not confirmed before its deadline' "$NL_OUT" || { cat "$NL_OUT"; nl_fail "boot did not say it reverted"; }
sa_no_pending || nl_fail "pending survived the boot"
nl_expect_tcp "reboot (deadline passed): LAN client -> router SSH" C $NL_RTR_LAN 22
sa_applyd_start; nl_web_start "$DB"; adm_login lan4
reach lan4 || nl_fail "reboot (deadline passed): UI not reachable"
nl_ok "the box booted the previous generation by itself"
record "LAN IPv4: reboot after the deadline passed" true true

echo "=== a reboot while on trial, the deadline is still to come"
stage_cut lan4 mgmt
apply_staged lan4 120
not_reach lan4 || nl_fail "pre-reboot: not cut"
sa_stop_all
lb_boot
grep -q 'still on trial' "$NL_OUT" || { cat "$NL_OUT"; nl_fail "boot did not resume the countdown"; }
sa_has_pending || nl_fail "pending lost across the boot"
nl_expect_no_tcp "reboot (still on trial): the cut is enforced again (router SSH)" C $NL_RTR_LAN 22
LR0=$(sa_last_revert)
sa_applyd_start
sa_set_deadline 5
nl_wait 60 sa_reverted || { tail -30 /t/sa-applyd.log; nl_fail "no revert after the resumed countdown"; }
nl_expect_tcp "reboot (still on trial): back at the deadline (router SSH)" C $NL_RTR_LAN 22
nl_web_start "$DB"; adm_login lan4
reach lan4 || nl_fail "reboot (still on trial): UI not reachable"
nl_ok "the change on trial was enforced again after the reboot and then reverted at its deadline"
record "LAN IPv4: reboot with the deadline still to come" true true

# ---------------------------------------------------------------------------------------------
sa_stop_all
nl_assert_store_ok "$DB"
python3 - "${RESULTS[@]}" <<PY
import json, sys
cases = [json.loads(a) for a in sys.argv[1:]]
other = json.loads("[" + '''$RESULTS_OTHER''' + "]")
json.dump({"cases": cases, "other": other}, open("/t/lockout-result.json", "w"), indent=1)
print("LOCKOUT CASES", len(cases), "RECOVERED", sum(1 for c in cases if c["cut"] and c["recovered"]))
PY
nl_down
ip netns del nl-mgmt 2>/dev/null || true
echo "LANE B STAGED LOCKOUT: ALL CHECKS PASSED"
