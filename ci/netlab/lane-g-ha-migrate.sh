#!/bin/bash
# Lane G, brief item 4: a member that runs the v1 fence controller moves to HA v2 by the update step (`patronus ha-sync migrate-v2`,
# run by the package's post-install). Proves, with the real binary and a real store:
#   - a v1 member (HA on, fence site file, peer status from the running controller) gets ha.v2 and the gate keys, derived from
#     those files, and keeps the old values under ha.v1_backup.*;
#   - --dry-run changes nothing; a second run does nothing (ha.v2 is decided);
#   - --revert restores the old values (and sets ha.v2=0 so no later update migrates again);
#   - a member whose peer name is unknown stays on v1 (store unchanged) and the error names it;
#   - once v2 has been applied (ha.v2.used_at) the revert is refused: the way back is the previous package.
# Needs /t/patronus (or $PATRONUS) and python3 (sqlite3 module).
set -euo pipefail
if [[ ${1:-} != inside ]]; then
    exec unshare --mount --pid --fork --mount-proc bash "$0" inside
fi
mount --make-rprivate /
PAT=${PATRONUS:-}
if [[ -z $PAT ]]; then
    for c in /t/patronus ./target/debug/patronus-cli ./patronus; do [[ -x $c ]] && PAT=$c && break; done
fi
[[ -x $PAT ]] || { echo "FAIL: no patronus binary (set PATRONUS)"; exit 1; }
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok - $*"; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# private /run, /etc/patronus and /etc/hostname: the lane never touches the host's
mkdir -p /run /etc/patronus
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /etc/patronus
mkdir -p /run/patronus
echo lane-a > "$work/hostname"
touch /etc/hostname 2>/dev/null || true
mount --bind "$work/hostname" /etc/hostname
DB=$work/config.db
P() { "$PAT" --db "$DB" "$@"; }
sql() { python3 -I -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); r=c.execute(sys.argv[2], sys.argv[3:]).fetchall(); c.commit(); print("\n".join("|".join(map(str,x)) for x in r))' "$DB" "$@"; }
val() { sql "select value from lan_settings where key=?" "$1"; }
dump() { sql "select key, value from lan_settings where key like 'ha.%' order by key"; }

P ha-sync status >/dev/null 2>&1 || true     # creates the store and runs its migrations
[[ -f $DB ]] || fail "no store was created"
sql "insert into lan_settings (key,value,updated_at) values ('ha.enabled','1',0),('ha.gate.secret','oldsecret',0)" >/dev/null
printf 'node=lane-a\nwan_dev=wan0\nlan_dev=lan0\nwan_mac=02:00:00:00:00:01\nlan_mac=02:00:00:00:00:02\nsecret=0123456789abcdef0123456789abcdef\n' > /etc/patronus/ha-fence.site
chmod 600 /etc/patronus/ha-fence.site
printf 'node=lane-b gen=3 phase=backup master=0 wan_down=0 wan_fail=0\n' > /run/patronus/ha-peer
before=$(dump)

echo "=== 1. no peer name: stays on v1, store unchanged"
rm /run/patronus/ha-peer
if out=$(P ha-sync migrate-v2 2>&1); then fail "migrated without a peer name: $out"; fi
grep -q "peer's node name" <<<"$out" || fail "the error does not name the peer: $out"
[[ $(dump) == "$before" ]] || fail "the store changed on a refused migration"
ok "refused, named, unchanged"
printf 'node=lane-b gen=3 phase=backup master=0 wan_down=0 wan_fail=0\n' > /run/patronus/ha-peer

echo "=== 2. dry run changes nothing"
out=$(P ha-sync migrate-v2 --dry-run 2>&1) || fail "dry run failed: $out"
grep -q "dry run" <<<"$out" || fail "no dry-run line: $out"
[[ $(dump) == "$before" ]] || fail "the store changed on a dry run"
ok "dry run"

echo "=== 3. the migration"
out=$(P ha-sync migrate-v2 2>&1) || fail "migrate failed: $out"
[[ $(val ha.v2) == 1 ]] || fail "ha.v2 is not on"
[[ $(val ha.gate) == 1 ]] || fail "ha.gate is not on"
[[ $(val ha.gate.shared_mac) == 02:00:00:00:00:01 ]] || fail "shared mac"
[[ $(val ha.gate.peer_node) == lane-b ]] || fail "peer node"
[[ $(val ha.gate.secret) == 0123456789abcdef0123456789abcdef ]] || fail "secret"
[[ $(val ha.v1_backup.ha.gate.secret) == oldsecret ]] || fail "the old secret was not kept"
ok "v2 on, gate keys derived, old values kept"
if grep -q "0123456789abcdef" <<<"$out"; then fail "the secret was printed"; fi
out2=$(P ha-sync migrate-v2 2>&1) || fail "second run failed"
grep -q "nothing to do" <<<"$out2" || fail "a second run did something: $out2"
ok "second run does nothing"

echo "=== 4. the way back"
P ha-sync migrate-v2 --revert >/dev/null 2>&1 || fail "revert failed"
[[ $(val ha.v2) == 0 ]] || fail "ha.v2 is not decided-off after the revert"
[[ $(val ha.gate.secret) == oldsecret ]] || fail "the secret was not restored"
[[ -z $(val ha.gate.peer_node) ]] || fail "the peer node key is still there"
[[ -z $(val ha.v1_backup.keys) ]] || fail "the backup was not cleaned"
out=$(P ha-sync migrate-v2 2>&1); grep -q "nothing to do" <<<"$out" || fail "a later update would migrate again: $out"
ok "reverted and decided"

echo "=== 5. after v2 has been used the way back is closed"
sql "delete from lan_settings where key='ha.v2'" >/dev/null
P ha-sync migrate-v2 >/dev/null 2>&1 || fail "second migration failed"
sql "insert into lan_settings (key,value,updated_at) values ('ha.v2.used_at','1',0)" >/dev/null
if out=$(P ha-sync migrate-v2 --revert 2>&1); then fail "revert allowed after use: $out"; fi
grep -q "previous package" <<<"$out" || fail "refusal does not say what to do: $out"
[[ $(val ha.v2) == 1 ]] || fail "refused revert changed ha.v2"
ok "closed after use"
echo "PASS lane-g-ha-migrate"
