#!/bin/bash
# ci/test-default-install-updates.sh PATRONUS-CLI: the release alarm (ci/check-default-install-updates.py) against overlays and indexes
# built here, with the REAL patronus-cli, and a negative control (a CLI that never offers anything must turn it red).
#   1. the published state of 2026-12-31: release 0.2.0 + daily builds above it: every installed build reaches the newest daily
#   2. no release at all (only dailies, two series): the fallback reaches the newest, whatever the series
#   3. a release passes the dailies (0.2.1, 0.3.0): in-series takes 0.2.1 for every 0.2.x build
#   4. embedded boards: one without a Stable entry (only dailies), one with a release and dailies, one with daily of two series
#   5. negative control: a CLI that says nothing = RELEASE ALARM, exit 1
set -euo pipefail
CLI=${1:?usage: test-default-install-updates.sh PATRONUS-CLI}
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
CHK="python3 -I $HERE/check-default-install-updates.py"
mk() { # DIR versions...
  d=$1; shift; mkdir -p "$d/net-firewall/patronus"; touch "$d/net-firewall/patronus/patronus-9999.ebuild"
  for v in "$@"; do touch "$d/net-firewall/patronus/patronus-$v.ebuild"; done
}
D1="0.2.0_p202612081200 0.2.0_p202612151200 0.2.0_p202612221200 0.2.0_p202612301426"
mk "$W/o1" 0.2.0 $D1
$CHK --cli "$CLI" --overlay "$W/o1" --report "$W/r1.json"
python3 -I - "$W/r1.json" <<'P'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["boards_checked"] == 4 and r["default_install_gets"] == r["newest_published"] == "0.2.0_p202612301426", r
P
mk "$W/o2" 0.2.0_p202612081200 0.2.0_p202612221200 0.3.0_p202612301426
$CHK --cli "$CLI" --overlay "$W/o2" --flavours server-openrc-x86_64
mk "$W/o3" 0.2.0 0.2.1 0.3.0 0.2.0_p202612221200 0.2.0_p202612301426
$CHK --cli "$CLI" --overlay "$W/o3" --flavours server-openrc-x86_64 --report "$W/r3.json"
python3 -I - "$W/r3.json" <<'P'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["alarms"] == 0, r   # the oldest build ends on its own series' newest release or daily, and that is what the rules allow
P
python3 -I - "$W/index.json" <<'P'
import json, sys
def e(board, v, track, init="openrc"):
    return {"track": track, "version": v, "date": "2026-12-30", "tier": "embedded", "board": board, "init": init, "arch": "aarch64", "image": "x.tar", "size": 1, "sha256": "0" * 64, "sig": "x.tar.asc"}
ents = [e("glinet,gl-ax1800", v, "daily") for v in ("0.2.0_p202612151200", "0.2.0_p202612301426")]
ents += [e("glinet,gl-ar750s-nor-nand", "0.2.0", "stable")] + [e("glinet,gl-ar750s-nor-nand", v, "daily") for v in ("0.2.0_p202612151200", "0.2.0_p202612301426")]
ents += [e("glinet,gl-ar750s-nor", v, "daily") for v in ("0.2.0_p202612151200", "0.3.0_p202612301426")]
json.dump({"schema": 1, "product": "patronus", "generated": "2026-12-31T00:00:00Z", "supported_series": [], "entries": ents}, open(sys.argv[1], "w"))
P
$CHK --cli "$CLI" --overlay "$W/o1" --index "$W/index.json" --flavours server-openrc-x86_64 --report "$W/r4.json"
python3 -I - "$W/r4.json" <<'P'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["boards_checked"] == 4 and r["alarms"] == 0, r
P
# negative control: a CLI that is deaf ONLY where the decision is made (`update status` says nothing about what it will install: what a default install
# got before 2026-12-31) must be RED. Everything else goes to the real CLI, so the store is created and the alarm itself runs.
REAL=$(readlink -f "$CLI")
cat > "$W/deaf-cli" <<S
#!/bin/sh
case " \$* " in *" update status "*) echo "Track:    Stable (releases)"; exit 0;; esac
exec "$REAL" "\$@"
S
chmod +x "$W/deaf-cli"
if $CHK --cli "$W/deaf-cli" --overlay "$W/o1" --flavours server-openrc-x86_64 > "$W/neg.out" 2>&1; then echo "the alarm stayed green for a CLI that offers nothing"; cat "$W/neg.out"; exit 1; fi
grep -q "FAIL RELEASE ALARM" "$W/neg.out" || { echo "the negative control failed for another reason than the alarm:"; cat "$W/neg.out"; exit 1; }
# and a CLI that cannot create its store is said plainly, never a traceback
printf '#!/bin/sh\nexit 0\n' > "$W/mute-cli"; chmod +x "$W/mute-cli"
if $CHK --cli "$W/mute-cli" --overlay "$W/o1" --flavours server-openrc-x86_64 > "$W/mute.out" 2>&1; then echo "green for a CLI without a store"; exit 1; fi
grep -q "FAIL RELEASE ALARM: the cli did not create its store" "$W/mute.out" && ! grep -q Traceback "$W/mute.out" || { echo "no clear line for a missing store:"; cat "$W/mute.out"; exit 1; }
echo "ok: the release alarm is green on real decisions, red on a CLI that offers nothing, and says so when the CLI has no store"
