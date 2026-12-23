#!/usr/bin/env bash
# Lane U (UI): the header search box driven in a real browser (ci/search-page-e2e.py, Playwright + Firefox) against the
# shipped patronus-web in the netlab router: results for ntp / wireguard / dns, Enter jumps to the section, keyboard
# use, light/dark, desktop and phone, and every index entry resolves to a 200 page that contains its section text.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

DB=/t/lane-u-search-ui.db
rm -f "$DB" "$NL_T/nl-jar"
PW=/opt/pw
[ -x "$PW/bin/playwright" ] || nl_fail "Playwright/Firefox are not preinstalled at $PW (ci/netlab/run.sh does it before the scenarios start)"
[ -f "$NL_T/search-page-e2e.py" ] || { echo "SKIP lane-u-search-ui: ci/search-page-e2e.py was not copied next to the scenarios"; exit 0; }

nl_write_installer_toml
nl_boot "$DB"
nl_web_start "$DB"; nl_login
nl_ok "booted: router with its web UI"

out=$(C env BASE_URL="$NL_UI" E2E_USER=admin E2E_PASSWORD="$NL_PASS" SHOT_DIR=/t/shots \
      "$PW/bin/python" "$NL_T/search-page-e2e.py" firefox 2>&1) && rc=0 || rc=$?
echo "$out"
[ "$rc" = 0 ] || nl_fail "the search page e2e failed (exit $rc)"
nl_ok "header search driven in Firefox (light/dark, desktop/phone): $(grep -c '^PASS:' <<<"$out") checks passed"
nl_web_stop
nl_down
echo "PASS lane-u-search-ui"
