#!/bin/sh
# The QEMU gate reads audit_log from a copy of config.db.  The config store is WAL (9eef4a628), so a copy of config.db alone misses
# every row not yet checkpointed: the copy used by qemu-gate.sh (config.db + -wal + -shm in a tar) must see them, the old plain copy must not.
set -e
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
mkdir "$d/live" "$d/old" "$d/new"
python3 - "$d/live" <<'PY' &
import sqlite3, sys, time, os
c = sqlite3.connect(sys.argv[1] + "/config.db"); c.execute("pragma journal_mode=wal"); c.execute("pragma wal_autocheckpoint=0")
c.execute("create table audit_log(action text, entity_type text)"); c.commit()
c.execute("insert into audit_log values('add','ssh_key')"); c.commit()
open(sys.argv[1] + "/ready", "w").close(); time.sleep(8)
PY
i=0; while [ ! -e "$d/live/ready" ] && [ $i -lt 50 ]; do sleep 0.2; i=$((i+1)); done
cp "$d/live/config.db" "$d/old/config.db"
( cd "$d/live" && tar cf "$d/a.tar" config.db config.db-wal config.db-shm 2>/dev/null; test -s "$d/a.tar" ) && tar xf "$d/a.tar" -C "$d/new"
python3 - "$d" <<'PY'
import sqlite3, sys
d = sys.argv[1]
def rows(p):
    try: return sqlite3.connect(p + "/config.db").execute("select action from audit_log").fetchall()
    except sqlite3.Error: return []
assert rows(d + "/old") == [], "plain copy unexpectedly sees the row (test setup wrong)"
assert rows(d + "/new") == [("add",)], "tar copy with -wal must see the row"
print("ok: plain cp misses the WAL row, tar with -wal/-shm sees it")
PY
wait
