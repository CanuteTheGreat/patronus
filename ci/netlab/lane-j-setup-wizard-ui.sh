#!/usr/bin/env bash
# Lane J (UI): the first-run setup wizard (/setup) driven in a real browser (ci/setup-wizard-e2e.py, Playwright + Firefox)
# against the shipped patronus-web in the netlab router. A store that never ran the wizard shows the "not set up yet" banner,
# it survives an unrelated firewall rule, the multi-step wizard sets host name / domain / time zone / NTP server, Apply
# stores them through the System and NTP settings and ends the banner, a bad time zone is refused. Fails, never skips, when
# Playwright is missing.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

DB=/t/lane-j-setup-wizard-ui.db
rm -f "$DB" "$NL_T/nl-jar"
PW=/opt/pw
[ -x "$PW/bin/playwright" ] || nl_fail "Playwright/Firefox are not preinstalled at $PW (ci/netlab/run.sh does it before the scenarios start)"
[ -f "$NL_T/setup-wizard-e2e.py" ] || { echo "SKIP lane-j-setup-wizard-ui: ci/setup-wizard-e2e.py was not copied next to the scenarios"; exit 0; }
rm -f /etc/chrony/chrony.conf

nl_write_installer_toml
nl_boot "$DB"
nl_web_start "$DB"; nl_login

out=$(C env BASE_URL="$NL_UI" E2E_USER=admin E2E_PASSWORD="$NL_PASS" E2E_WAN_IF="$NL_WAN_IF" E2E_LAN_IF="$NL_LAN_IF" \
      E2E_WAN_CIDR="$NL_RTR_WAN/24" SHOT_DIR="$NL_T/shots" \
      "$PW/bin/python" "$NL_T/setup-wizard-e2e.py" firefox 2>&1) && rc=0 || rc=$?
echo "$out"
[ "$rc" = 0 ] || nl_fail "the setup wizard e2e failed (exit $rc)"
[ "$(cat /etc/hostname)" = fw1 ] || nl_fail "/etc/hostname is not fw1 after the wizard: $(cat /etc/hostname)"
[ "$(cat /etc/timezone)" = America/Los_Angeles ] || nl_fail "/etc/timezone is not America/Los_Angeles after the wizard"
nl_ok "setup wizard driven in Firefox: $(grep -c '^PASS:' <<<"$out") checks passed"
nl_web_stop
echo "PASS lane-j-setup-wizard-ui"
