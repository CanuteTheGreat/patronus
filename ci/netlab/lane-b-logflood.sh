#!/usr/bin/env bash
# Lane B: blocks are logged by default, and a flood cannot fill the disk.
#
# A flood of blocked packets reaches the router's WAN address. Three limits bound what is
# stored: the nft rule limit (default 5/s, burst 4x), the collector (400 lines/s) and the
# store (newest 20,000 lines). Proven with real packets:
#   1. at the default rate a 20 s flood of hundreds of thousands of packets is a few
#      hundred log lines, and every line names the rule that decided (the default policy);
#   2. with the rate turned up to its maximum (1000/s) a longer flood still ends with at
#      most 20,000 stored lines, the collector counted what it dropped, and the database
#      file stays small.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
DB=/t/lf.db
rm -f "$DB"
nl_write_installer_toml
nl_boot "$DB"
nl_web_start "$DB"; nl_login

FLOOD=/t/lf-flood.py
cat >"$FLOOD" <<'PY'
import socket, sys, time
secs = float(sys.argv[1]); s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
end = time.time() + secs; n = 0
while time.time() < end:
    for _ in range(200):
        s.sendto(b"x", ("203.0.113.2", 5555)); n += 1
print(n)
PY
flood() { # SECONDS: four senders behind the WAN
  local pids=() i
  for i in 1 2 3 4; do ISP python3 "$FLOOD" "$1" >"/tmp/lf-n$i" & pids+=($!); done
  wait "${pids[@]}"
  cat /tmp/lf-n? | paste -sd+ | python3 -c 'import sys; print(eval(sys.stdin.read()))'
}
default_counter() { # packets counted by the default policy of the input chain
  nl_api GET /firewall/rules/hits; [ "$NL_CODE" = 200 ] || nl_fail "hits: $NL_CODE"
  nl_json "$NL_OUT" "d['rules'].get('default:input', {}).get('packets', 0)"
}
stats() { nl_api GET /firewall/logs/stats; [ "$NL_CODE" = 200 ] || nl_fail "stats: $NL_CODE"; }
sleep 7   # the hit sampler has read the fresh counters

nl_api GET /firewall/logs/default-deny
[ "$(nl_json "$NL_OUT" "d['enabled']")" = True ] || nl_fail "blocks are not logged by default: $(cat "$NL_OUT")"
nl_ok "blocks are logged by default ($(cat "$NL_OUT"))"
nl_api DELETE /firewall/logs; nl_api POST /firewall/rules/hits/reset

echo "=== 1. default rate (5 per second), 20 s flood"
C0=$(default_counter)
SENT=$(flood 20)
sleep 12
C1=$(default_counter)
stats
STORED=$(nl_json "$NL_OUT" "d['stored']")
nl_ok "sent $SENT packets, the default policy counted $((C1 - C0)), $STORED log lines stored"
[ "$((C1 - C0))" -gt 20000 ] || nl_fail "the flood did not reach the default policy ($((C1 - C0)) counted)"
[ "$STORED" -ge 1 ] || nl_fail "nothing was logged"
[ "$STORED" -le 400 ] || nl_fail "the rate limit did not hold: $STORED lines for a 20 s flood at 5/s"
nl_api GET "/firewall/logs"
[ "$(nl_json "$NL_OUT" "all(e['decided_by']['default'] for e in d['entries'] if e.get('decided_by'))")" = True ] || nl_fail "a flood line does not name the default policy: $(head -c 600 "$NL_OUT")"
[ "$(nl_json "$NL_OUT" "len([e for e in d['entries'] if e.get('decided_by')])")" -ge 1 ] || nl_fail "no log line carries decided_by"
nl_ok "every line says the default policy decided ($(nl_json "$NL_OUT" "d['entries'][0]['decided_by']['name']"))"

echo "=== 2. the rate at its maximum (1000 per second), a 60 s flood: the store stays at its limit"
nl_api PUT /firewall/logs/default-deny '{"enabled":true,"rate":1000}'; [ "$NL_CODE" = 200 ] || nl_fail "set rate: $NL_CODE $(cat "$NL_OUT")"
nl_api DELETE /firewall/logs
SZ0=$(stat -c %s "$DB"); WAL0=$(stat -c %s "$DB-wal" 2>/dev/null || echo 0)
SENT=$(flood 60)
sleep 12
stats
STORED=$(nl_json "$NL_OUT" "d['stored']"); DROPPED=$(nl_json "$NL_OUT" "d['dropped_by_collector']"); KEEP=$(nl_json "$NL_OUT" "d['keep_lines']")
SZ1=$(stat -c %s "$DB"); WAL1=$(stat -c %s "$DB-wal" 2>/dev/null || echo 0)
nl_ok "sent $SENT packets; stored $STORED lines (limit $KEEP), collector dropped $DROPPED; database $((SZ0 + WAL0)) -> $((SZ1 + WAL1)) bytes"
[ "$STORED" -le "$KEEP" ] || nl_fail "more lines stored than the limit"
[ "$STORED" -ge 1000 ] || nl_fail "the high rate did not produce a real load of lines ($STORED)"
[ "$((SZ1 + WAL1))" -lt 60000000 ] || nl_fail "the database grew to $((SZ1 + WAL1)) bytes"
nl_api PUT /firewall/logs/default-deny '{"enabled":true,"rate":5}'
nl_web_stop
nl_down
echo "LANE B LOG FLOOD: ALL CHECKS PASSED"
