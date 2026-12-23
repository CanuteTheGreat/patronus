#!/usr/bin/env bash
# Lane W (UI): the Packages page and the component hints in a real browser (ci/packages-page-e2e.py) with a FAKE
# `emerge` on PATH and PATRONUS_PORTAGE_ROOT pointing at a scratch tree: broken Portage is named and repaired with
# one click, a failing install shows Failed + reason + log tail + Retry (it used to stay "running" forever because
# the web user could not read the job's exit file), a retry shows Done, and the VPN page shows the same state.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

DB=/t/lane-w-packages-ui.db
rm -f "$DB" "$NL_T/nl-jar"
PW=/opt/pw
[ -x "$PW/bin/playwright" ] || nl_fail "Playwright is not preinstalled at $PW"
[ -f "$NL_T/packages-page-e2e.py" ] || { echo "SKIP lane-w-packages-ui: ci/packages-page-e2e.py was not copied next to the scenarios"; exit 0; }

ROOT=/t/pk-root; MODE=/t/pk-mode; BIN=/t/pk-bin
rm -rf "$ROOT" "$BIN" /var/lib/patronus/pkgjobs; mkdir -p "$ROOT/etc/portage/repos.conf" "$BIN"
ln -s ../../var/db/repos/gentoo/profiles/default/linux/amd64/23.0 "$ROOT/etc/portage/make.profile"
printf '[gentoo]\nlocation = /var/db/repos/gentoo\n' > "$ROOT/etc/portage/repos.conf/gentoo.conf"
echo ok > "$MODE"
cat > "$BIN/emerge" <<EOF
#!/bin/sh
# fake emerge: --sync builds the tree; other runs fail or succeed by $MODE
case "\$*" in
  *--sync*) mkdir -p "$ROOT/var/db/repos/gentoo/profiles/default/linux/amd64/23.0"; echo "Syncing repository gentoo"; exit 0;;
esac
sleep 2
if [ "\$(cat $MODE)" = fail ]; then
  printf '\033[31m!!!\033[0m Could not resolve host: distfiles.gentoo.org\n'; exit 1
fi
echo ">>> Emerging (1 of 1) \$*"; exit 0
EOF
chmod +x "$BIN/emerge"
export PATH="$BIN:$PATH" PATRONUS_PORTAGE_ROOT="$ROOT"

nl_write_installer_toml
rm -rf /var/lib/patronus/net /run/patronus
nl_boot "$DB"
nl_web_start "$DB"; nl_login

out=$(C env BASE_URL="$NL_UI" E2E_USER=admin E2E_PASSWORD="$NL_PASS" FAKE_MODE_FILE="$MODE" SHOT_DIR="${SHOT_DIR:-/t}" \
      "$PW/bin/python" "$NL_T/packages-page-e2e.py" firefox 2>&1) && rc=0 || rc=$?
echo "$out"
[ "$rc" = 0 ] || { tail -30 "$NL_T/nl-web.log"; nl_fail "the packages page e2e failed (exit $rc)"; }
nl_ok "packages page driven in Firefox: $(grep -c '^PASS:' <<<"$out") checks passed"
nl_web_stop
echo "PASS lane-w-packages-ui"
