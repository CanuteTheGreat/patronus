#!/usr/bin/env bash
# Lane B netlab test: floating rules (interface lists, direction) and interface groups.
# Runs INSIDE the capped netlab container (ci/netlab/run.sh) as root with the shipped binaries in /t.
#
#   client  ---- rtr-lan  [ rtr ] rtr-wan ---- isp ---- inet (www 198.51.100.10, blocked 198.51.100.20)
#   client2 ---- rtr-opt1 [     ]            (192.168.60.0/24, role opt1)
#   client3 ---- rtr-opt2 [     ]            (192.168.70.0/24, role opt2)
#
# Group `trusted` = @lan + @opt1 (a role and a device name mix is covered by the unit tests). A rule on the
# group drops for EVERY member and not for the non-member (opt2): in the input chain (a service on the
# router) and in the forward chain (traffic to the internet host). A floating accept rule lists three
# interfaces at once. Changing the members re-applies the rules; deleting a group in use is refused.
set -eu
. "$(dirname "$0")/lib.sh"

T=/t/laneb-groups
rm -rf "$T"; mkdir -p "$T"
DB=$T/config.db
export NO_COLOR=1 CLICOLOR=0 PATRONUS_INIT=direct PATRONUS_NET_DIR=$T/net PATRONUS_RUN_DIR=$T/run
C2() { ip netns exec nl-c2 "$@"; }
C3() { ip netns exec nl-c3 "$@"; }

dump() {
  echo "--- debug: nft"; R nft list table inet patronus 2>&1 | head -120 || true
  [ -f "$NL_T/nl-web.log" ] && { echo "--- web log"; tail -30 "$NL_T/nl-web.log"; }; true
}
fail() { dump; nl_fail "$*"; }
cleanup() { nl_web_stop; nl_down; ip netns del nl-c2 2>/dev/null || true; ip netns del nl-c3 2>/dev/null || true; }
trap cleanup EXIT

must() { # CODE METHOD PATH [JSON]
  local want=$1; shift
  nl_api "$@"
  [ "$NL_CODE" = "$want" ] || fail "$1 $2 -> $NL_CODE (want $want): $(cat "$NL_OUT")"
}

nl_up
for n in c2 c3; do ip netns add nl-$n; ip -n nl-$n link set lo up; done
ip link add rtr-opt1 netns nl-rtr type veth peer name e0 netns nl-c2
ip link add rtr-opt2 netns nl-rtr type veth peer name e0 netns nl-c3
C2 ip addr add 192.168.60.10/24 dev e0; C2 ip link set e0 up; C2 ip route add default via 192.168.60.1
C3 ip addr add 192.168.70.10/24 dev e0; C3 ip link set e0 up; C3 ip route add default via 192.168.70.1
nl_write_installer_toml
nl_apply "$DB" || { cat "$NL_OUT"; fail "boot apply"; }
nl_assert_router_baseline
nl_web_start "$DB"
nl_login
must 200 PUT /interfaces/rtr-opt1 '{"role":"opt1","ipv4_mode":"static","ipv4":["192.168.60.1/24"]}'
must 200 PUT /interfaces/rtr-opt2 '{"role":"opt2","ipv4_mode":"static","ipv4":["192.168.70.1/24"]}'
nl_bg R python3 "$NL_T/nl-http.py" 0.0.0.0 7777

reach() { # NS-HELPER URL -> prints ok|blocked
  if "$1" curl -s --max-time 3 -o /dev/null "$2"; then echo ok; else echo blocked; fi
}
svc="http://192.168.50.1:7777/"

# --- the group and the rules ------------------------------------------------
must 400 POST /firewall/interface-groups '{"name":"bad name","members":["@lan"]}'
must 400 POST /firewall/interface-groups '{"name":"nested","members":["@group:x"]}'
must 201 POST /firewall/interface-groups '{"name":"trusted","description":"lan + opt1","members":["@lan","@opt1"]}'
must 400 POST /firewall/interface-groups '{"name":"trusted","members":["@lan"]}'
nl_api GET /firewall/interface-groups
python3 - "$NL_OUT" <<'EOF' || fail "group listing: $(cat "$NL_OUT")"
import json, sys
g = json.load(open(sys.argv[1]))
assert len(g) == 1 and g[0]["name"] == "trusted" and g[0]["token"] == "@group:trusted", g
assert g[0]["devices"] == ["rtr-lan", "rtr-opt1"], g
EOF
nl_ok "group API: create, duplicate/bad names refused, members resolved to devices"
must 400 POST /firewall/rules '{"name":"x","chain":"input","action":"drop","interface":"@group:nope","protocol":"tcp","port":"7777","description":"x"}'
grep -q 'does not exist' "$NL_OUT" || fail "unknown group message: $(cat "$NL_OUT")"
must 400 POST /firewall/rules '{"name":"x","chain":"input","action":"drop","interface":"@lan,@dmz","protocol":"tcp","port":"7777","description":"x"}'
# nft wraps long element lists over lines: compare the flattened members
grp_is() { # "dev dev"
  local got; got=$(R nft list set inet patronus ifgrp_trusted | tr -d '\n\t' | grep -oE 'elements = \{[^}]*\}' | tr -d '",{}=' | sed 's/elements//' | xargs)
  [ "$got" = "$1" ] || fail "set ifgrp_trusted has [$got], want [$1]"
}
must 201 POST /firewall/rules '{"name":"grp-svc-drop","chain":"input","action":"drop","interface":"@group:trusted","protocol":"tcp","port":"7777","description":"grp-svc-drop"}'
# floating accept on THREE interfaces at once; first match wins, so the group drop above stays in front
must 201 POST /firewall/rules '{"name":"float-svc","chain":"input","action":"accept","interface":"@lan,@opt1,@opt2","protocol":"tcp","port":"7777","description":"float-svc"}'
must 201 POST /firewall/rules '{"name":"grp-fwd-drop","chain":"forward","action":"drop","interface":"@group:trusted","destination":"198.51.100.20","description":"grp-fwd-drop"}'
must 201 POST /firewall/rules '{"name":"float-fwd","chain":"forward","action":"accept","interface":"@opt1,@opt2","description":"float-fwd"}'
nl_assert_nft_has 'set ifgrp_trusted' 'iifname @ifgrp_trusted tcp dport 7777 drop' \
  'iifname { "rtr-lan", "rtr-opt1", "rtr-opt2" } tcp dport 7777 accept' 'iifname @ifgrp_trusted ip daddr 198.51.100.20 drop'
grp_is 'rtr-lan rtr-opt1'
nl_ok "the group is an nft set (elements = its devices) and the rules reference it; the floating accept is an inline set"

# --- input chain: a service on the router ------------------------------------
[ "$(reach C "$svc")" = blocked ] || fail "member rtr-lan reached the service"
nl_ok "the group blocks every member: client (lan) cannot reach the router service"
[ "$(reach C2 "http://192.168.60.1:7777/")" = blocked ] || fail "member rtr-opt1 reached the service"
nl_ok "the group blocks every member: client2 (opt1) cannot reach it either"
[ "$(reach C3 "http://192.168.70.1:7777/")" = ok ] || fail "non-member rtr-opt2 was blocked"
nl_ok "a non-member is not affected: client3 (opt2) reaches the service (floating accept)"

# --- forward chain -------------------------------------------------------------
[ "$(reach C "http://$NL_BLOCKED/")" = blocked ] || fail "member lan reached the blocked host"
[ "$(reach C2 "http://$NL_BLOCKED/")" = blocked ] || fail "member opt1 reached the blocked host"
[ "$(reach C3 "http://$NL_BLOCKED/")" = ok ] || fail "non-member opt2 cannot reach the blocked host"
[ "$(reach C "http://$NL_WWW/")" = ok ] && [ "$(reach C2 "http://$NL_WWW/")" = ok ] || fail "members cannot reach the other host"
nl_ok "forward chain: the group blocks lan and opt1 (not opt2) towards 198.51.100.20, everything else flows"

# --- membership change re-applies -----------------------------------------------
must 200 PUT /firewall/interface-groups/trusted '{"members":["@lan","@opt2"]}'
grp_is 'rtr-lan rtr-opt2'
[ "$(reach C2 "http://192.168.60.1:7777/")" = ok ] || fail "opt1 left the group but is still blocked"
[ "$(reach C3 "http://192.168.70.1:7777/")" = blocked ] || fail "opt2 joined the group but is not blocked"
[ "$(reach C2 "http://$NL_BLOCKED/")" = ok ] && [ "$(reach C3 "http://$NL_BLOCKED/")" = blocked ] || fail "forward chain did not follow the membership"
nl_ok "membership change re-applies rules: opt1 freed, opt2 now blocked (input and forward)"

# re-assigning a NIC moves it in and out of the group without touching a rule
must 200 PUT /interfaces/rtr-opt1 '{"role":"opt2","ipv4_mode":"static","ipv4":["192.168.60.1/24"]}'
must 200 PUT /interfaces/rtr-opt2 '{"role":"opt1","ipv4_mode":"static","ipv4":["192.168.70.1/24"]}'
nl_api GET /firewall/interface-groups/trusted
grep -q '"rtr-opt1"' "$NL_OUT" && grep -q '"@opt2"' "$NL_OUT" || fail "group after role swap: $(cat "$NL_OUT")"
[ "$(reach C2 "http://192.168.60.1:7777/")" = blocked ] || fail "after the role swap rtr-opt1 (now @opt2) should be blocked"
nl_ok "swapping the roles of two NICs moves them in and out of the group (members are roles)"
must 200 PUT /interfaces/rtr-opt1 '{"role":"opt1","ipv4_mode":"static","ipv4":["192.168.60.1/24"]}'
must 200 PUT /interfaces/rtr-opt2 '{"role":"opt2","ipv4_mode":"static","ipv4":["192.168.70.1/24"]}'

# --- in-use delete, unassigned roles ---------------------------------------------
must 400 DELETE /firewall/interface-groups/trusted
grep -qF 'is used by rule \"grp-svc-drop\"' "$NL_OUT" || fail "delete refusal message: $(cat "$NL_OUT")"
nl_ok "delete of a group in use is refused with the rule names"
must 201 POST /firewall/rules '{"name":"ghost-role","chain":"input","action":"drop","interface":"@opt7,@opt8","protocol":"tcp","port":"7777","description":"ghost-role"}'
nl_assert_nft_lacks 'ghost-role'
nl_ok "a rule whose roles nobody holds is skipped, not widened to every interface"
[ "$(reach C3 "http://192.168.70.1:7777/")" = blocked ] || fail "box state changed"

# --- floating rule round trip --------------------------------------------------------
must 201 POST /firewall/rules '{"name":"float-out","chain":"forward","action":"drop","interface":"@opt1,@wan","direction":"out","protocol":"udp","port":"5353","description":"float-out"}'
nl_api GET /firewall/rules
ID=$(python3 -c 'import json,sys; print([r["id"] for r in json.load(open(sys.argv[1])) if r["name"]=="float-out"][0])' "$NL_OUT")
nl_api GET /firewall/rules/$ID
python3 - "$NL_OUT" <<'EOF' || fail "round trip: $(cat "$NL_OUT")"
import json, sys
r = json.load(open(sys.argv[1]))
assert (r["interface"], r["direction"], r["interface_out"]) == ("@opt1,@wan", "out", "any"), r
EOF
nl_assert_nft_has 'oifname { "rtr-wan", "rtr-opt1" } udp dport 5353 drop'
must 201 POST /firewall/rules '{"name":"float-any","chain":"forward","action":"drop","interface":"@opt1,@wan","direction":"any","protocol":"tcp","port":"5354","description":"float-any"}'
nl_assert_nft_has 'iifname { "rtr-wan", "rtr-opt1" } tcp dport 5354 drop' 'oifname { "rtr-wan", "rtr-opt1" } tcp dport 5354 drop'
nl_ok "floating rule on two interfaces: direction out and any render as oifname / iifname sets and GET returns what was PUT"

# --- the group survives a reboot -----------------------------------------------------
nl_web_stop
nl_boot "$DB"
nl_assert_nft_has 'iifname @ifgrp_trusted tcp dport 7777 drop'
grp_is 'rtr-lan rtr-opt2'
nl_ok "after reboot (fresh namespaces + patronus apply) the group and its rules are back"
echo "lane-b-interface-groups: all assertions passed"
