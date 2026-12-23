#!/usr/bin/env bash
# Lane U (UI): the Firewall > Rules table at scale driven in a real browser (ci/firewall-rules-page-e2e.py, Playwright +
# Firefox): 60 seeded rules, actions visible at 1440 px, description shown, one-box filter (name/description/address/
# port), Clone right below the original, inline enable switch. The kernel is checked here: the disabled rule's port is
# gone from `nft list ruleset`, the cloned rule's port appears twice.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

DB=/t/lane-u-firewall-ui.db
rm -f "$DB" "$NL_T/nl-jar"
PW=/opt/pw
[ -x "$PW/bin/playwright" ] || nl_fail "Playwright/Firefox are not preinstalled at $PW (ci/netlab/run.sh does it before the scenarios start)"
[ -f "$NL_T/firewall-rules-page-e2e.py" ] || { echo "SKIP lane-u-firewall-ui: ci/firewall-rules-page-e2e.py was not copied next to the scenarios"; exit 0; }

nl_write_installer_toml
nl_boot "$DB"
nl_web_start "$DB"; nl_login
nl_ok "booted: router with its web UI"

out=$(C env BASE_URL="$NL_UI" E2E_USER=admin E2E_PASSWORD="$NL_PASS" \
      "$PW/bin/python" "$NL_T/firewall-rules-page-e2e.py" 2>&1) && rc=0 || rc=$?
echo "$out"
[ "$rc" = 0 ] || nl_fail "the firewall rules page e2e failed (exit $rc)"
off=$(sed -n 's/^SEED_PORT_OFF=//p' <<<"$out"); clone=$(sed -n 's/^SEED_PORT_CLONE=//p' <<<"$out")
rs=$(nl_ruleset)
if grep -q "dport $off" <<<"$rs"; then nl_fail "disabled rule (port $off) is still in the kernel ruleset"; fi
nl_ok "disabled rule (port $off) is not in nft list ruleset"
[ "$(grep -c "dport $clone" <<<"$rs")" -ge 2 ] || nl_fail "cloned rule (port $clone) is not in the kernel ruleset twice"
nl_ok "original and clone (port $clone) are both in nft list ruleset"
nl_web_stop
nl_down
echo "PASS lane-u-firewall-ui"
