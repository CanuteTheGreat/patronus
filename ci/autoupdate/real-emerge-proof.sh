#!/bin/bash
# REAL emerge-level proof of the automatic update's rollback, in a throwaway Gentoo container
# (patronus-ci-base: has the Gentoo tree, Portage, quickpkg, nft). Never run it on a router.
#
#   ci/autoupdate/real-emerge-proof.sh /path/to/patronus-cli
#
# Real: the engine binary, emaint sync of a local git overlay, quickpkg, emerge (build + merge +
# pkg_postinst of ebuilds), emerge --usepkgonly for the rollback, nft (the table `inet patronus`
# is what the health check looks at), ip, ping, the Portage policy masks the engine writes.
# Faked (a container has none of these): `patronus-be` (a script that records the call; there is
# no ZFS root, PATRONUS_AU_MOUNTS points at a mounts file that says so), the `@world` update
# (a wrapper prints "skipped": a full world update of the base image is not the thing under test),
# and the package: net-firewall/patronus here is a tiny test ebuild whose pkg_postinst sets up the
# nft table (0.3.1, 0.3.3) or removes it (0.3.2: "a broken new version").
set -euo pipefail
BIN=${1:?path to patronus-cli}
T=/tmp/au-proof; rm -rf "$T"; mkdir -p "$T/fakebin"
OV=/srv/patronus-test-overlay
say() { printf '\n=== %s\n' "$*"; }
fail() { echo "PROOF FAILED: $*"; exit 1; }

export RUST_LOG=warn PATRONUS_DB=$T/config.db PATRONUS_AU_MOUNTS=$T/mounts PATRONUS_AU_HEALTH_TRIES=2 PATRONUS_AU_HEALTH_GAP_SECS=2 \
       PATRONUS_AU_SYNC_DELAY_SECS=1 PATRONUS_AU_SERVICE_WAIT_SECS=0 PATRONUS_AU_MIN_FREE_MB=50 PATRONUS_AU_MIN_FREE_TMP_MB=50
echo "rpool/ROOT/gentoo / zfs rw 0 0" > "$T/mounts"
cat > "$T/fakebin/patronus-be" <<'EOF'
#!/bin/sh
[ "$1" = "--help" ] && exit 0
echo "FAKE patronus-be $*" >> /tmp/au-proof/be.log
EOF
cat > "$T/fakebin/emerge" <<'EOF'
#!/bin/sh
echo "emerge $*" >> /tmp/au-proof/calls.log
case "$*" in *@world*) echo "FAKE: @world update skipped in this proof"; exit 0 ;; esac
exec /usr/sbin/emerge "$@"
EOF
cat > "$T/fakebin/emaint" <<'EOF'
#!/bin/sh
echo "emaint $*" >> /tmp/au-proof/calls.log
exec /usr/sbin/emaint "$@"
EOF
cat > "$T/fakebin/quickpkg" <<'EOF'
#!/bin/sh
echo "quickpkg $*" >> /tmp/au-proof/calls.log
exec /usr/sbin/quickpkg "$@"
EOF
chmod +x "$T"/fakebin/*
export PATH="$T/fakebin:$PATH"

say "set up: a local git overlay named 'patronus' with net-firewall/patronus-0.3.1"
rm -rf /var/db/repos/patronus-overlay /var/db/repos/patronus /etc/portage/repos.conf/patronus*.conf "$OV"
mkdir -p "$OV/metadata" "$OV/profiles" "$OV/net-firewall/patronus"
echo "patronus" > "$OV/profiles/repo_name"
printf 'masters = gentoo\nthin-manifests = true\n' > "$OV/metadata/layout.conf"
ebuild() { # version postinst-body [preinst-body]
cat > "$OV/net-firewall/patronus/patronus-$1.ebuild" <<EOF
EAPI=8
DESCRIPTION="test package standing in for Patronus ($1)"
HOMEPAGE="https://example.invalid"
LICENSE="MIT"
SLOT="0"
KEYWORDS="amd64 arm64"
S="\${WORKDIR}"
src_unpack() { :; }
src_install() {
	exeinto /usr/bin
	newexe - patronus-testpkg <<'SH'
#!/bin/sh
echo $1
SH
	insinto /etc/patronus
	newins - testpkg.conf <<<"shipped by $1"
}
pkg_preinst() {
${3:-:}
}
pkg_postinst() {
$2
}
EOF
}
NFT_UP='	nft delete table inet patronus 2>/dev/null; nft -f - <<NFT
table inet patronus {
 chain input { type filter hook input priority 0; policy accept; tcp dport 22 accept; tcp dport 443 accept; udp dport 53 accept; }
}
NFT'
NFT_DOWN='	nft delete table inet patronus 2>/dev/null; true'
ebuild 0.3.1 "$NFT_UP"
git -C "$OV" init -q -b main 2>/dev/null || git -C "$OV" init -q
git -C "$OV" -c user.email=t@t -c user.name=t add -A
git -C "$OV" -c user.email=t@t -c user.name=t commit -q -m 0.3.1

say "the database: policy In-series, track Stable, overlay = the local git repo"
$BIN autoupdate status >/dev/null 2>&1   # creates and migrates the store
python3 - "$PATRONUS_DB" "$OV" <<'PY'
import sqlite3,sys
db=sqlite3.connect(sys.argv[1])
for k,v in [("update.policy","in-series"),("update.track","stable"),("update.offset_min","0"),("update.chosen","yes"),
            ("update.overlay_uri","file://"+sys.argv[2]),("update.repo_location","/var/db/repos/patronus"),("update.window_start","03:00"),("update.window_end","05:00")]:
    db.execute("INSERT INTO system_config(key,value,updated_at) VALUES(?,?,strftime('%s','now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(k,v))
db.commit()
PY

say "install 0.3.1 for real with Portage (the engine writes the repos.conf entry on its first run; do it by hand once)"
mkdir -p /etc/portage/repos.conf
cat > /etc/portage/repos.conf/patronus.conf <<EOF
[patronus]
location = /var/db/repos/patronus
sync-type = git
sync-uri = file://$OV
auto-sync = yes
EOF
/usr/sbin/emaint sync -r patronus >/dev/null
mkdir -p /etc/portage/package.accept_keywords; echo "net-firewall/patronus ~amd64 ~arm64" > /etc/portage/package.accept_keywords/patronus-test
/usr/sbin/emerge --ask=n --quiet-build=y --oneshot =net-firewall/patronus-0.3.1 >/dev/null 2>&1 || fail "could not install the test 0.3.1"
[ "$(patronus-testpkg)" = "0.3.1" ] || fail "0.3.1 not installed"
nft list table inet patronus >/dev/null || fail "0.3.1's postinst did not create the table"
echo "installed: $(ls /var/db/pkg/net-firewall | grep -E "^patronus-[0-9]")"

say "health as the engine sees it now"
$BIN autoupdate health | tr -d '\n '; echo

say "NIGHT 1: publish 0.3.2 (its postinst removes the firewall table: a broken release)"
ebuild 0.3.2 "$NFT_DOWN"
git -C "$OV" -c user.email=t@t -c user.name=t add -A; git -C "$OV" -c user.email=t@t -c user.name=t commit -q -m 0.3.2
export PATRONUS_AU_NOW="2026-12-24 03:30"
set +e; $BIN autoupdate run; rc=$?; set -e
echo "exit status: $rc (1 = rolled back, reported to the unit)"
[ "$rc" = 1 ] || fail "expected exit 1"
[ "$(patronus-testpkg)" = "0.3.1" ] || fail "the previous version is not back"
[ "$(ls /var/db/pkg/net-firewall | grep -E '^patronus-[0-9]')" = "patronus-0.3.1" ] || fail "Portage does not show 0.3.1 as the only installed version"
nft list table inet patronus >/dev/null || fail "the firewall table is not back after the rollback (the reinstalled 0.3.1's postinst should have made it)"
echo "after: $(ls /var/db/pkg/net-firewall | grep -E "^patronus-[0-9]")  table present: yes"
$BIN autoupdate status 2>/dev/null
ST=$($BIN autoupdate status 2>/dev/null); grep -q "last result: rolled-back" <<<"$ST" || fail "status does not say rolled-back"
grep -q "pre-upgrade-autoupdate-" "$T/be.log" || fail "no snapshot call before the update"
ls /var/lib/patronus/autoupdate/ 2>/dev/null; [ ! -e /var/lib/patronus/autoupdate/run.json ] || fail "journal left behind"

say "NIGHT 2 (same version still published): it is not tried again"
export PATRONUS_AU_NOW="2026-12-25 03:30"
$BIN autoupdate run
$BIN autoupdate status 2>/dev/null | sed -n 1,3p
[ "$(patronus-testpkg)" = "0.3.1" ] || fail "retried the rolled-back version"

say "NIGHT 3: 0.3.3 published (fixed): installed, health good"
ebuild 0.3.3 "$NFT_UP"
git -C "$OV" -c user.email=t@t -c user.name=t add -A; git -C "$OV" -c user.email=t@t -c user.name=t commit -q -m 0.3.3
export PATRONUS_AU_NOW="2026-12-26 03:30"
$BIN autoupdate run
[ "$(patronus-testpkg)" = "0.3.3" ] || fail "0.3.3 not installed"
nft list table inet patronus >/dev/null || fail "table missing after 0.3.3"
$BIN autoupdate status 2>/dev/null | sed -n 1,4p
ST=$($BIN autoupdate status 2>/dev/null); grep -q "last result: updated" <<<"$ST" || fail "status does not say updated"


installed_one() { ls /var/db/pkg/net-firewall | grep -E '^patronus-[0-9]'; }
power_cut_at() { # name version hook-marker : starts the engine, waits for the marker, kills everything
  local name=$1 ver=$2 marker=$3
  rm -f "/tmp/$marker"; : > "$T/cut.log"
  setsid $BIN autoupdate run > "$T/cut.log" 2>&1 &
  local pid=$!
  for i in $(seq 1 300); do [ -e "/tmp/$marker" ] && break; sleep 1; done
  [ -e "/tmp/$marker" ] || { cat "$T/cut.log"; fail "$name: the engine never reached $marker"; }
  echo "$name: the engine is inside Portage's $marker of $ver; cutting the power (kill -9 of the engine and of everything Portage runs)"
  kill -9 "$pid" 2>/dev/null || true
  pkill -9 -f 'emerge' || true; pkill -9 -f 'ebuild.sh' || true; pkill -9 -f 'sleep 300' || true
  sleep 2
  echo "left behind: $(ls /var/db/pkg/net-firewall | grep -E 'patronus-[0-9]|MERGING' | tr '\n' ' ') journal: $(cat /var/lib/patronus/autoupdate/run.json 2>/dev/null | tr -d '\n ' | cut -c1-140)"
  rm -f /var/lib/patronus/autoupdate/lock
}

say "POWER CUT 1, with the real emerge: 0.3.4 published, the engine is killed while Portage runs its pkg_preinst"
ebuild 0.3.4 "$NFT_UP" 'touch /tmp/au-at-preinst; sleep 300'
git -C "$OV" -c user.email=t@t -c user.name=t add -A; git -C "$OV" -c user.email=t@t -c user.name=t commit -q -m 0.3.4
export PATRONUS_AU_NOW="2026-12-27 03:30"
power_cut_at cut1 0.3.4 au-at-preinst
export PATRONUS_AU_NOW="2026-12-27 09:00"
set +e; $BIN autoupdate run; rc=$?; set -e
echo "recovery exit status: $rc"
[ "$(installed_one | wc -l)" = 1 ] || fail "not exactly one patronus version installed after recovery: $(installed_one)"
L=$(ls /var/db/pkg/net-firewall); ! grep -q MERGING <<<"$L" || fail "a -MERGING- directory is left"
V=$(installed_one | sed 's/patronus-//'); [ "$(patronus-testpkg)" = "$V" ] || fail "program ($(patronus-testpkg)) and package database ($V) disagree"
nft list table inet patronus >/dev/null || fail "firewall table missing after recovery"
[ ! -e /var/lib/patronus/autoupdate/run.json ] || fail "journal left behind"
echo "after recovery: $V, table present"; $BIN autoupdate status 2>/dev/null | sed -n 1,3p

say "POWER CUT 2, with the real emerge: 0.3.5 published, the engine is killed while Portage runs its pkg_postinst (installed whole, not yet verified)"
ebuild 0.3.5 "touch /tmp/au-at-postinst; sleep 300; $NFT_UP"
git -C "$OV" -c user.email=t@t -c user.name=t add -A; git -C "$OV" -c user.email=t@t -c user.name=t commit -q -m 0.3.5
export PATRONUS_AU_NOW="2026-12-28 03:30"
power_cut_at cut2 0.3.5 au-at-postinst
export PATRONUS_AU_NOW="2026-12-28 09:00"
set +e; $BIN autoupdate run; rc=$?; set -e
echo "recovery exit status: $rc"
[ "$(installed_one | wc -l)" = 1 ] || fail "not exactly one patronus version installed after recovery 2: $(installed_one)"
V=$(installed_one | sed 's/patronus-//'); [ "$(patronus-testpkg)" = "$V" ] || fail "program and package database disagree after recovery 2"
nft list table inet patronus >/dev/null || fail "firewall table missing after recovery 2 (the interrupted postinst never ran: the engine must notice)"
[ ! -e /var/lib/patronus/autoupdate/run.json ] || fail "journal left behind (2)"
echo "after recovery 2: $V, table present"; $BIN autoupdate status 2>/dev/null | sed -n 1,3p

say "the policy masks Portage got from the setting (in-series: the next series is masked)"
cat /etc/portage/package.mask/patronus-policy

say "policy None: nothing at all (no sync, no emerge, no quickpkg, no network)"
python3 - "$PATRONUS_DB" <<'PY'
import sqlite3,sys
d=sqlite3.connect(sys.argv[1]); d.execute("update system_config set value='none' where key='update.policy'"); d.commit()
PY
n=$(wc -l < "$T/calls.log"); : > "$T/be.log"
PATRONUS_AU_NOW="2026-12-27 03:30" $BIN autoupdate run
[ "$(wc -l < "$T/calls.log")" = "$n" ] || fail "policy None ran a command"
[ ! -s "$T/be.log" ] || fail "policy None took a snapshot"
echo "no command was run"
echo
echo "PROOF OK"
