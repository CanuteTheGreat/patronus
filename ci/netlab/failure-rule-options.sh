#!/usr/bin/env bash
# A rule must do what it says (audit 2026-12-22, FW-017/019/020): options Patronus cannot enforce (TCP flags, ICMP type, DSCP, state
# options) used to be accepted, stored and ignored, so "drop tcp syn to X" dropped ALL tcp to X. They are refused with a message that
# names the option, nothing is stored, the running ruleset does not change, and a plain rule still works.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

DB=/t/ropt.db
rm -f "$DB" "$DB-journal" "$DB-wal" "$DB-shm"
nl_write_installer_toml
nl_boot "$DB"
nl_web_start "$DB"; nl_login
before=$(nl_ruleset_fingerprint)
nl_expect_http "baseline: web reachable" http://blocked.example.test/

try() { # NAME JSON-FRAGMENT
  nl_api POST /firewall/rules "{\"name\":\"opt-$1\",\"chain\":\"forward\",\"action\":\"drop\",\"interface\":\"@lan\",\"protocol\":\"tcp\",\"source\":\"any\",\"destination\":\"198.51.100.20\",\"port\":\"80\",\"description\":\"opt-$1\",\"enabled\":true,$2}"
  [ "$NL_CODE" = 400 ] || nl_fail "$1: want 400, got $NL_CODE $(cat "$NL_OUT")"
  grep -qF "$1" "$NL_OUT" || nl_fail "$1: the message does not name the option: $(cat "$NL_OUT")"
  nl_ok "$1 refused: $(head -c 150 "$NL_OUT")"
}
try tcp_flags '"tcp_flags":"syn"'
try icmp_type '"icmp_type":"echo-request"'
try dscp '"dscp":"cs1"'
try max_states '"max_states":100'
try state_type '"state_type":"synproxy"'

nl_api GET /firewall/rules
if grep -q 'opt-' "$NL_OUT"; then nl_fail "a refused rule was stored: $(cat "$NL_OUT")"; fi
nl_ok "nothing stored"
[ "$(nl_ruleset_fingerprint)" = "$before" ] || nl_fail "the running ruleset changed"
nl_expect_http "the traffic the refused rules would have dropped still flows" http://blocked.example.test/

nl_api POST /firewall/rules '{"name":"plain","chain":"forward","action":"drop","interface":"@lan","protocol":"tcp","source":"any","destination":"198.51.100.20","port":"80","description":"plain","enabled":true}'
[ "$NL_CODE" = 201 ] || nl_fail "plain rule: $NL_CODE $(cat "$NL_OUT")"
nl_expect_http_blocked "a plain rule is enforced" http://blocked.example.test/
nl_web_stop
echo "PASS failure-rule-options"
