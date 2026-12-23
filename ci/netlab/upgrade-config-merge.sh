#!/usr/bin/env bash
# Update path of the configuration files, on the real binaries: an installed system (admin-edited /etc/patronus/*.toml, the shipped
# defaults of the PREVIOUS package version, Portage's CONFIG_PROTECT) is updated through the web UI's "Update Patronus" job, then
# through the ebuild's own pkg_preinst/pkg_postinst shell. Afterwards:
#   * the live file is the MERGED file: every setting the admin made is still there, new defaults are added, the key the new
#     template no longer has (`[dhcp] enabled = false`) is commented out, the admin's own comments and keys are untouched;
#   * no ._cfg file is left; a timestamped backup exists; the System page API reports "N keys added, M kept, K conflicts";
#   * a conflict (admin changed a key whose default also changed) keeps the admin's value and is reported;
#   * revert restores the files from before the update, byte for byte;
#   * an invalid merge result changes nothing.
# Stub `emerge` plays Portage for the package merge (new defaults unprotected under /usr/share/patronus/defaults, the protected /etc
# copies left alone and the new default written next to them as ._cfg0000_<file>): this proves OUR half, not Portage's.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
nl_write_installer_toml

# the tree under test: the shipped template and the image ebuild's real shell
SRC=${PATRONUS_SRC:-$NL_T/src}
EB=$SRC/gentoo/live-iso/project/image/patronus-image.ebuild
NEW=$NL_T/new-defaults; mkdir -p "$NEW"
# The shipped files are now bare bones (settings live in the database), so the merge ENGINE is proven against the last
# pre-settings-database templates, kept as fixtures; the new bare-bones file is checked by the import tests instead.
cp "$SRC"/crates/patronus-config/tests/fixtures/patronus-shipped-before.toml "$NEW/patronus.toml"
cp "$SRC"/crates/patronus-config/tests/fixtures/web-auth-shipped-before.toml "$NEW/web-auth.toml"
[ -f "$EB" ] || nl_fail "image ebuild missing: $EB"
ln -sf "$P" /usr/bin/patronus-cli   # where the ebuild looks (${EPREFIX}/usr/bin/patronus-cli)

ETC=/etc/patronus; DEF=/usr/share/patronus/defaults; BASE=/var/lib/patronus/config-base; ST=/var/lib/patronus/config-merge
rm -rf "$DEF" "$BASE" "$ST" "$ETC"/._cfg* /var/lib/patronus/updates
mkdir -p "$ETC" "$DEF"

# ---- the installed system of the PREVIOUS version: its template, edited by the admin ------------------------------------------
OLD_TOML=$NL_T/old-patronus.toml
cat > "$OLD_TOML" <<'OLD'
# Patronus Firewall Configuration
# This file uses TOML format

[system]
hostname = "patronus"
domain = "local"
timezone = "UTC"

[network]
wan_interface = "eth0"
lan_interface = "eth1"

[firewall]
default_input = "drop"
default_forward = "drop"
default_output = "accept"
ipv6 = true

[dhcp]
# DHCP server configuration
enabled = false
# range_start = "192.168.1.100"

[logging]
level = "info"
OLD
sed -e 's/hostname = "patronus"/hostname = "edge-fw-7"  # the Hamburg box/' \
    -e 's/wan_interface = "eth0"/wan_interface = "enp9s0"/' \
    -e 's/level = "info"/level = "debug"/' \
    -e 's/^ipv6 = true/ipv6 = false/' "$OLD_TOML" > "$ETC/patronus.toml"
printf '\n# my own notes\n[custom]\nsite = "hamburg"\n' >> "$ETC/patronus.toml"
printf 'admin_groups = ["netops", "wheel"]\noperator_groups = []\nreadonly_groups = []\n' > "$ETC/web-auth.toml"
cp "$ETC/patronus.toml" "$NL_T/live-before.toml"; cp "$ETC/web-auth.toml" "$NL_T/auth-before.toml"
# this system predates the merge: there are no defaults under /usr/share and no recorded base

# ---- Portage stand-in ----------------------------------------------------------------------------------------------------------
STUB=/usr/local/bin/emerge
cat > $STUB <<STUBEOF
#!/bin/sh
# merges "the new package version": unprotected defaults replaced, protected /etc files differing from the previous default get ._cfg0000_
mkdir -p $DEF
for f in patronus.toml web-auth.toml; do
  cp "\$NL_NEW_DEFAULTS/\$f" $DEF/\$f
  if ! cmp -s "\$NL_NEW_DEFAULTS/\$f" $ETC/\$f; then cp "\$NL_NEW_DEFAULTS/\$f" $ETC/._cfg0000_\$f; fi
done
echo "stub-emerge: merged \$*"
STUBEOF
chmod +x $STUB
export NL_NEW_DEFAULTS=$NEW

DB=/t/upgrade-config-merge.db
rm -f "$DB" "$NL_T/nl-jar"
nl_boot "$DB"
nl_web_start "$DB"; nl_login

echo "=== 1. the web UI update job merges"
nl_api_ok "start the Patronus update" POST /system/updates/apply '{"scope":"patronus"}'
for _ in $(seq 1 60); do
  nl_api GET /system/updates
  [ "$(nl_json "$NL_OUT" "d['job']['state']")" != running ] && break
  sleep 1
done
[ "$(nl_json "$NL_OUT" "d['job']['exit_code']")" = 0 ] \
  || nl_fail "update job did not finish ok: $(cat "$NL_OUT")"
nl_ok "update job finished (exit 0)"
ls "$ETC"/._cfg* >/dev/null 2>&1 && nl_fail "a ._cfg file is left: $(ls "$ETC"/._cfg*)"
nl_ok "no ._cfg file left"
L=$ETC/patronus.toml
grep -qx 'hostname = "edge-fw-7"  # the Hamburg box' "$L" || nl_fail "hostname (with its comment) changed: $(cat "$L")"
grep -qx 'wan_interface = "enp9s0"' "$L" || nl_fail "wan_interface changed"
grep -qx 'level = "debug"' "$L" || nl_fail "log level changed"
grep -qx 'ipv6 = false' "$L" || nl_fail "ipv6 changed"
grep -qx 'site = "hamburg"' "$L" && grep -qx '# my own notes' "$L" || nl_fail "the admin's own section/comment was touched"
grep -qx 'admin_groups = \["netops", "wheel"\]' "$ETC/web-auth.toml" || nl_fail "web-auth admin_groups changed"
nl_ok "every setting the admin made is unchanged (values, comments, own sections)"
grep -q '^\[dhcp\]' "$L" && nl_fail "[dhcp] is still live"
grep -qx '# enabled = false' "$L" && grep -q 'config-merge: .*removed upstream' "$L" || nl_fail "[dhcp] enabled=false was not commented out with a note: $(cat "$L")"
nl_ok "the dead [dhcp] enabled = false is commented out with a note"
ls "$ST"/backups/patronus.toml.*.bak >/dev/null || nl_fail "no timestamped backup"
cmp -s "$(ls "$ST"/backups/patronus.toml.*.bak | head -1)" "$NL_T/live-before.toml" || nl_fail "the backup is not the pre-update file"
cmp -s "$BASE/patronus.toml" "$NEW/patronus.toml" || nl_fail "the merge base is not the new default"
nl_ok "timestamped backup of the pre-update file; the new default is the next merge's base"
nl_api_ok "System page report" GET /system/config-merge
SUMMARY=$(nl_json "$NL_OUT" "d['summary']")
[[ $SUMMARY =~ ^configuration\ updated:\ [0-9]+\ keys\ added,\ [0-9]+\ kept,\ 0\ conflicts$ ]] || nl_fail "summary: $(cat "$NL_OUT")"
DIFFS=$(nl_json "$NL_OUT" "[f['outcome']['diff'] for f in d['files']]")
[[ $DIFFS == *'enabled = false'* ]] || nl_fail "no diff in the report"
nl_ok "System page API: $(nl_json "$NL_OUT" "d['summary']"), with the diff"

echo "=== 2. revert restores the files from before the update"
nl_api_ok "revert" POST /system/config-merge/revert '{}'
cmp -s "$L" "$NL_T/live-before.toml" || nl_fail "revert did not restore patronus.toml byte for byte"
nl_ok "revert: patronus.toml is byte-identical to the pre-update file"
nl_api_code "second revert" 400 POST /system/config-merge/revert '{}'
nl_web_stop

echo "=== 3. the next version (ebuild pkg_preinst + pkg_postinst): a new key, a changed default and a conflict"
# version N+2's default: a new section, the log level default moved info -> warn (the admin has debug: a conflict), a new key in [web]
cp "$NEW/patronus.toml" "$NL_T/n2.toml"
sed -i 's/^level = "info"/level = "warn"/' "$NL_T/n2.toml"
printf '\n[telemetry]\n# how often\ninterval = 30\n' >> "$NL_T/n2.toml"
# the merged system again (re-run the merge of step 1 for the old->new default; revert left the base at the new default)
rm -f "$BASE/patronus.toml"; rm -f "$ST"/last-*.json
cp "$NL_T/live-before.toml" "$L"
patronus-cli config merge --quiet --version 9.0 >/dev/null
# portage: preinst of the new version runs first (old default is installed: base stays), then the files are replaced, then postinst
pre=$(awk '/Configuration merge base/{p=1} p{print} p&&/^\tfi$/{exit}' "$EB")
post=$(awk '/Merge the new shipped defaults into the live files/{p=1} p{print} p&&/^\tfi$/{exit}' "$EB")
[ -n "$pre" ] && [ -n "$post" ] || nl_fail "cannot find the merge steps in $EB"
run_phase() { bash -c "EROOT=; ROOT=; EPREFIX=; PVR=9.1; ewarn() { echo \"WARN: \$*\"; }; elog() { echo \"\$*\"; }; ph() { $1 ; }; ph"; }
run_phase "$pre"
cmp -s "$BASE/patronus.toml" "$NEW/patronus.toml" || nl_fail "preinst changed an existing base"
cp "$NL_T/n2.toml" "$DEF/patronus.toml"; cp "$NL_T/n2.toml" "$ETC/._cfg0000_patronus.toml"
cp "$L" "$NL_T/live-n1.toml"
run_phase "$post" | tee "$NL_T/post.out"
ls "$ETC"/._cfg* >/dev/null 2>&1 && nl_fail "postinst left a ._cfg file"
grep -qx 'level = "debug"' "$L" || nl_fail "the conflicting key lost the admin's value"
grep -q '^\[telemetry\]' "$L" && grep -qx 'interval = 30' "$L" || nl_fail "the new section was not added"
patronus-cli config merge --status --json | python3 -c '
import json,sys
d=json.load(sys.stdin)
f=[x for x in d["files"] if x["file"].endswith("patronus.toml")][0]["outcome"]["report"]
assert [c["key"] for c in f["conflicts"]]==["logging.level"], f
assert f["conflicts"][0]["ours"]=="\"debug\"" and f["conflicts"][0]["theirs"]=="\"warn\"", f
assert "telemetry.interval" in f["added"], f
print("ok - conflict reported: logging.level yours \"debug\" kept, default info -> warn not applied; added", f["added"])'
nl_ok "postinst merged: new section added, conflict kept and reported, no ._cfg"

echo "=== 4. an invalid result changes nothing"
cp "$L" "$NL_T/live-n2.toml"
printf '\n[web]\nhttps_port = "not-a-port"\n' > "$NL_T/bad-default.toml"
cp "$NL_T/n2.toml" "$NL_T/n3.toml"; cat "$NL_T/bad-default.toml" >> "$NL_T/n3.toml"
cp "$NL_T/n3.toml" "$DEF/patronus.toml"; cp "$NL_T/n3.toml" "$ETC/._cfg0000_patronus.toml"
if patronus-cli config merge --quiet >"$NL_T/rej.out" 2>&1; then nl_fail "an invalid merge result was accepted: $(cat "$NL_T/rej.out")"; fi
cmp -s "$L" "$NL_T/live-n2.toml" || nl_fail "the live file changed although the merge result was invalid"
[ -e "$ETC/._cfg0000_patronus.toml" ] || nl_fail "the ._cfg file was removed although the merge was rejected"
nl_ok "invalid merge result rejected: live file untouched, ._cfg kept for the next attempt"
echo "PASS upgrade-config-merge"
