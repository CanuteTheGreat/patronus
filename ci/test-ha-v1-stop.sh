#!/usr/bin/env bash
# The stop in pkg_pretend (marker ha-v1-update-stop): a version of the package that cannot convert a running v1 HA pair must refuse to be
# merged over one (measured 2026-12-30: both members of a lab pair ended without a WAN owner). The real function is cut out of the
# image ebuild (= the published package) and of the 9999 ebuild and run against fixture stores; sqlite3 is a python shim (the router has the CLI).
# Usage: ci/test-ha-v1-stop.sh [repo-root]
set -euo pipefail
cd "${1:-$(dirname "$0")/..}"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir -p "$t/bin" "$t/root/etc/patronus" "$t/root/var/lib/patronus"
cat > "$t/bin/sqlite3" <<'PY'
#!/usr/bin/env python3
import sqlite3, sys
args = [a for a in sys.argv[1:]]
while args and args[0].startswith("-"):
    args = args[2:] if args[0] == "-cmd" else args[1:]
sys.argv = [sys.argv[0]] + args
c = sqlite3.connect(sys.argv[1])
for r in c.execute(sys.argv[2]).fetchall():
    print("|".join(map(str, r)))
PY
chmod +x "$t/bin/sqlite3"
rc=0
bad() { echo "FAIL: $*" >&2; rc=1; }
db=$t/root/var/lib/patronus/config.db
site=$t/root/etc/patronus/ha-fence.site
mk() {  # mk [key=value ...] : a fresh store with these lan_settings
  rm -f "$db"; python3 -I - "$db" "$@" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1]); c.execute("create table lan_settings (key text primary key, value text, updated_at integer)")
for kv in sys.argv[2:]:
    k, v = kv.split("=", 1); c.execute("insert into lan_settings values (?,?,0)", (k, v))
c.commit()
PY
}
for e in gentoo/live-iso/project/image/patronus-image.ebuild gentoo/net-firewall/patronus/patronus-9999.ebuild; do
  fn=$(sed -n '/^pkg_pretend() {/,/^}/p' "$e")
  [ -n "$fn" ] || { bad "$e has no pkg_pretend"; continue; }
  grep -q 'ha-v1-update-stop' "$e" || bad "$e lost the marker ha-v1-update-stop"
  run() {  # run REPLACING_VERSIONS [VAR=val...] -> exit status of pkg_pretend (die returns 7)
    local rv=$1; shift
    ( set +u; eerror() { :; }; die() { echo "DIE: $*" >"$t/die"; return 7; }; ROOT=/; unset PATRONUS_ALLOW_V1_UPDATE
      export EPREFIX=$t/root PATH=$t/bin:$PATH; for kv in "$@"; do export "$kv"; done
      REPLACING_VERSIONS=$rv; eval "$fn"; pkg_pretend )
  }
  expect() { local want=$1 name=$2; shift 2; local got=0; run "$@" || got=$?; [ "$got" = "$want" ] || bad "$e: $name: exit $got, want $want"; }
  echo x > "$site"
  mk ha.enabled=1;                    expect 7 "active v1 pair (HA on, site file, no ha.v2) is refused" 0.2.0
  mk ha.enabled=1 ha.v2=0;            expect 7 "ha.v2=0 (taken back) is still a v1 pair" 0.2.0
  mk ha.enabled=true;                 expect 7 "ha.enabled=true counts" 0.2.0
  mk ha.enabled=1 ha.v2=1;            expect 0 "a pair already on v2 is not stopped" 0.2.0
  mk ha.enabled=0;                    expect 0 "failover off is not stopped" 0.2.0
  mk;                                 expect 0 "no HA setting is not stopped" 0.2.0
  mk ha.enabled=1;                    expect 0 "a first install (nothing replaced) is not stopped" ""
  mk ha.enabled=1;                    expect 0 "PATRONUS_ALLOW_V1_UPDATE=1 overrides" 0.2.0 PATRONUS_ALLOW_V1_UPDATE=1
  rm -f "$site"; mk ha.enabled=1;     expect 0 "no fence site file (not a v1 pair) is not stopped" 0.2.0
  echo x > "$site"; rm -f "$db";      expect 0 "no store is not stopped" 0.2.0
  echo x > "$site"; mk ha.enabled=1; run 0.2.0 || true
  grep -q 'refusing to update over an active v1 HA pair' "$t/die" || bad "$e: the refusal text is missing"
  echo "ok - $e"
done
[ $rc -eq 0 ] && echo "PASS test-ha-v1-stop"
exit $rc
