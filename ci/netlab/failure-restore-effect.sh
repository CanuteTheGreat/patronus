#!/usr/bin/env bash
# A restore must change the system, not only answer "ok" (audit 2026-12-22, item 4): every path that puts an older configuration back
# (history revert through the API, `patronus config rollback`) is judged by the kernel ruleset and real traffic.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
DB=/t/restore-effect.db
rm -f "$DB" "$DB-journal" "$DB-wal" "$DB-shm" "$NL_T/nl-jar"
nl_write_installer_toml
nl_boot "$DB"
nl_web_start "$DB"; nl_login
rule() { nl_api POST /firewall/rules "{\"name\":\"$1\",\"chain\":\"forward\",\"action\":\"drop\",\"interface\":\"@lan\",\"protocol\":\"tcp\",\"source\":\"any\",\"destination\":\"$2\",\"port\":\"80\",\"description\":\"$1\",\"enabled\":true}"; [ "$NL_CODE" = 201 ] || nl_fail "add $1: $NL_CODE $(cat "$NL_OUT")"; }
# A generation holds the configuration as it was right AFTER its change (pfSense/OPNsense do the same), so "back to before
# LABEL" is the generation just below the one named LABEL. Both helpers print an id.
rev_named() { # LABEL: id of the newest generation made by that change (its state includes the change)
  nl_api GET /system/history
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d if isinstance(d,list) else d.get("revisions",d.get("history",[])); print(max(r["id"] for r in d if sys.argv[2] in r.get("summary","")))' "$NL_OUT" "$1"
}
rev_before() { # LABEL: id of the generation just below the one named LABEL (the state without the change)
  nl_api GET /system/history
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d if isinstance(d,list) else d.get("revisions",d.get("history",[])); d.sort(key=lambda r:-r["id"]); i=[k for k,r in enumerate(d) if sys.argv[2] in r.get("summary","")][0]; print(d[i+1]["id"])' "$NL_OUT" "$1"
}
nl_expect_http "baseline" http://blocked.example.test/
rule keep-a 198.51.100.10
rule second-b 198.51.100.20
nl_expect_http_blocked "A enforced" http://www.example.test/
nl_expect_http_blocked "B enforced" http://blocked.example.test/
ID=$(rev_before "create firewall rule second-b")
AFTER=$(rev_named "create firewall rule second-b")
echo "=== history revert through the API (revision $ID: before rule B)"
nl_api POST "/system/history/$ID/restore" '{}'
[ "$NL_CODE" = 200 ] || nl_fail "history restore: $NL_CODE $(cat "$NL_OUT")"
echo "answer: $(head -c 300 "$NL_OUT")"
nl_assert_nft_has keep-a
nl_assert_nft_lacks second-b
nl_expect_http "after the revert B no longer blocks" http://blocked.example.test/
nl_expect_http_blocked "after the revert A still blocks" http://www.example.test/
echo "=== and forward again: generation $AFTER (the state right after rule B) puts B back into the kernel"
nl_api POST "/system/history/$AFTER/restore" '{}'
[ "$NL_CODE" = 200 ] || nl_fail "forward restore: $NL_CODE $(cat "$NL_OUT")"
nl_assert_nft_has second-b
nl_expect_http_blocked "after restoring forward B blocks again" http://blocked.example.test/
echo "=== restoring what is already running changes nothing and says so"
nl_api POST "/system/history/$AFTER/restore" '{}'
[ "$NL_CODE" = 200 ] || nl_fail "same-state restore: $NL_CODE $(cat "$NL_OUT")"
grep "nothing changed" "$NL_OUT" >/dev/null || nl_fail "a restore of the running configuration did not say so: $(head -c 300 "$NL_OUT")"
nl_assert_nft_has second-b
nl_api POST "/system/history/$ID/restore" '{}'
[ "$NL_CODE" = 200 ] || nl_fail "second revert: $NL_CODE"
nl_assert_nft_lacks second-b

echo "=== patronus config rollback"
rule third-c 198.51.100.20
nl_expect_http_blocked "C enforced" http://blocked.example.test/
nl_web_stop
R "$P" --db "$DB" config generations --json >"$NL_OUT" 2>/dev/null
ID=$(python3 -c 'import json,sys; g=json.load(open(sys.argv[1]))["generations"]; i=[x["message"] for x in g].index("create firewall rule third-c"); print(g[i+1]["id"])' "$NL_OUT") || { cat "$NL_OUT"; nl_fail "no generation before third-c"; }
R "$P" --db "$DB" config rollback "$ID" >"$NL_OUT" 2>&1 || { cat "$NL_OUT"; nl_fail "rollback failed"; }
nl_assert_nft_lacks third-c
nl_expect_http "after the rollback C no longer blocks" http://blocked.example.test/

echo "=== patronus validate / deploy: junk is refused, an export is really deployed"
printf 'not a config\nsites: []\n' > /t/re-junk.yaml
printf '<?xml version="1.0"?><opnsense><system/></opnsense>' > /t/re-opn.xml
: > /t/re-empty.yaml
for f in re-junk.yaml re-opn.xml re-empty.yaml; do
  if R "$P" --db "$DB" validate "/t/$f" >"$NL_OUT" 2>&1; then cat "$NL_OUT"; nl_fail "validate accepted $f"; fi
  if R "$P" --db "$DB" deploy "/t/$f" >"$NL_OUT" 2>&1; then cat "$NL_OUT"; nl_fail "deploy accepted $f and said: $(tail -1 "$NL_OUT")"; fi
  nl_ok "$f refused by validate and deploy: $(grep -v '^→' "$NL_OUT" | head -1 | cut -c1-120)"
done
nl_assert_nft_lacks third-c
fp=$(nl_ruleset_fingerprint)
# an export that holds rule third-c: deploy puts it into force on the running box
R "$P" --db "$DB" config export -o /t/re-export.json >/dev/null 2>&1
R "$P" --db "$DB" validate /t/re-export.json >"$NL_OUT" 2>&1 || { cat "$NL_OUT"; nl_fail "validate refused a real export"; }
nl_web_start "$DB"; nl_login; rule third-c 198.51.100.20; nl_web_stop
nl_assert_nft_has third-c
R "$P" --db "$DB" deploy /t/re-export.json >"$NL_OUT" 2>&1 || { cat "$NL_OUT"; nl_fail "deploy of a real export failed"; }
nl_assert_nft_lacks third-c
[ "$(nl_ruleset_fingerprint)" = "$fp" ] || nl_fail "deploy did not bring back the exported ruleset"
nl_expect_http "deploy put the old configuration into force: C no longer blocks" http://blocked.example.test/
echo "PASS failure-restore-effect"
