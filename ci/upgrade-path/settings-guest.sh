#!/usr/bin/env bash
# settings-guest.sh WORK INIT SSHPORT KEY WEBUSER WEBPASS PAYLOAD_TAR
# Runs on the KVM host against the disposable guest (previous release installed). PAYLOAD_TAR = `tar czf` of
# payload/{bin,files} and repo/ (see settings-payload.sh). Prints CHECK lines; never prints a password.
set -euo pipefail
umask 077
work=$1 init=$2 port=$3 key=$4 webuser=$5 webpass=$6 payload=$7
check() { printf 'CHECK %s\n' "$*"; }
# SETTINGS_PROOF_HOLD=1: on any failure keep the guest running (a person can ssh in with the same key and port) instead of tearing it down
trap 'rc=$?; if [[ $rc -ne 0 && -n ${SETTINGS_PROOF_HOLD:-} ]]; then echo "HELD: ssh -i $key -p $port root@127.0.0.1" >&2; sleep 7200; fi; exit $rc' EXIT
guest() {
    ssh -q -i "$key" -p "$port" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o ConnectTimeout=4 -o BatchMode=yes root@127.0.0.1 "$@"
}
boot_id() { guest cat /proc/sys/kernel/random/boot_id; }
wait_boot() {
    local previous=${1:-} current
    for _ in $(seq 1 120); do
        if current=$(boot_id) && [[ -n $current && $current != "$previous" ]]; then return 0; fi
        sleep 3
    done
    echo "Guest did not reach SSH on a new boot" >&2; return 1
}
reboot_guest() { local p; p=$(boot_id); guest reboot || true; wait_boot "$p"; }
# A capture is "--- name" sections. The ruleset is compared apart: when the new tree ships a different firewall renderer than the previous
# release (other lanes), its text legitimately differs from the previous release's. RULESET_REF then names the ruleset section a
# control upgrade of main WITHOUT the settings change produced; the settings change must not alter that by one byte.
without_ruleset() { awk '/^--- /{skip=($0=="--- ruleset")} !skip' "$1"; }
ruleset_of() { awk '/^--- /{on=($0=="--- ruleset"); next} on' "$1"; }
compare_after() { # compare_after BEFORE AFTER WHAT
    diff -u <(without_ruleset "$1") <(without_ruleset "$2") || { echo "effective settings, routes or ports differ: $3" >&2; return 1; }
    if [[ -n ${RULESET_REF:-} ]]; then
        diff -u <(ruleset_of "$RULESET_REF") <(ruleset_of "$2") || { echo "nft ruleset differs from the control upgrade of main: $3" >&2; return 1; }
    else
        diff -u <(ruleset_of "$1") <(ruleset_of "$2") || { echo "nft ruleset differs: $3" >&2; return 1; }
    fi
}
restart_services() {
    case $init in
        openrc) guest 'rc-service patronus-applyd restart; rc-service patronus-web restart' >/dev/null 2>&1 ;;
        systemd) guest 'systemctl restart patronus-applyd patronus-web' >/dev/null 2>&1 ;;
    esac
}

# what an administrator sees and the router does: the effective web and update settings through the API, the ruleset
# (stateless: no counters), routes, and the two web ports answering
capture() {
    local target=$1
    for _ in $(seq 1 40); do
        if guest bash -s -- "$webuser" "$webpass" < "$(dirname "$0")/settings-capture.sh" > "$target" 2>"$work/capture.err"
        then return 0; fi
        sleep 3
    done
    echo "capture failed: $(tail -3 "$work/capture.err")" >&2; return 1
}

wait_boot
capture "$work/set-before.tmp" || exit 1

# ---- 1. put values in the OLD files (what an admin of the previous release did), restart onto them -------------------------
guest bash -s <<'G'
set -eu
f=/etc/patronus/patronus.toml
cp -p $f /root/patronus.toml.orig; cp -p /etc/patronus/web-auth.toml /root/web-auth.toml.orig
sed -i 's|^# extra_https_ports = \[8443\].*|extra_https_ports = [9443]|; s|^# channel = "stable".*|channel = "testing"|' $f
grep -q '^extra_https_ports = \[9443\]' $f && grep -q '^channel = "testing"' $f
sed -i 's|^admin_groups .*|admin_groups    = ["patronus-admin", "wheel", "labops"]|; s|^operator_groups .*|operator_groups = ["labnoc"]|' /etc/patronus/web-auth.toml
grep -q labops /etc/patronus/web-auth.toml && grep -q labnoc /etc/patronus/web-auth.toml
mkdir -p /root/old-bin && cp -a /usr/bin/patronus-cli /usr/bin/patronus-web /usr/bin/patronus-install /root/old-bin/
G
# a real reboot of the previous release onto the old files: the baseline is a steady boot (the LAN address, for one, is taken over at boot)
reboot_guest
capture "$work/before"
grep -q '^9443 200' "$work/before" || { echo 'the old files did not open 9443 on the previous release' >&2; cat "$work/before" >&2; exit 1; }
grep '"https_port": 443' "$work/before" >/dev/null && grep '"extra_https_ports": \[9443\]' "$work/before" >/dev/null
grep '"channel": "testing"' "$work/before" >/dev/null
grep 'tcp dport { 22, 80, 443, 9443 }' "$work/before" >/dev/null
old_product=$(guest 'portageq best_version / net-firewall/patronus')
check "previous release $old_product: web 443 + 9443 and channel testing come from the OLD files, ruleset and routes recorded"

# ---- 2. upgrade to the payload built from the tree under test ---------------------------------------------------------------
# an installed image carries no Portage tree: sync first, the way update-guest.sh does (a public mirror can change a Manifest mid-fetch)
for attempt in 1 2 3 4; do
    guest 'NOCOLOR=true emerge --sync' > "$work/sync.log" 2>&1 && break
    [[ $attempt -lt 4 ]] || { echo 'emerge --sync failed four times' >&2; exit 1; }
    sleep 60
done
cat "$payload" | guest 'rm -rf /var/tmp/sp && mkdir -p /var/tmp/sp && tar xzf - -C /var/tmp/sp'
ver=$(guest 'portageq best_version / net-firewall/patronus' | sed 's|^net-firewall/patronus-||; s|-r[0-9]*$||; s|_p[0-9]*||')
newver="${ver}_p$(date -u +%Y%m%d%H%M)99"
guest bash -s -- "$newver" <<'G'
set -eu
v=$1
P=/var/tmp/sp/payload
cp -a /usr/bin/patronus-install $P/bin/
chmod -R a+rX $P
R=/var/db/repos/settingsproof
rm -rf $R; mkdir -p $R/metadata $R/profiles $R/net-firewall/patronus
echo settingsproof > $R/profiles/repo_name
printf 'masters = gentoo\nthin-manifests = true\nsign-manifests = false\n' > $R/metadata/layout.conf
cp /var/tmp/sp/repo/net-firewall/patronus/patronus-image.ebuild $R/net-firewall/patronus/patronus-$v.ebuild
# the host script runs with umask 077: Portage reads the ebuild as an unprivileged user
chmod -R a+rX $R /var/tmp/sp
mkdir -p /etc/portage/repos.conf
printf '[settingsproof]\nlocation = %s\n' $R > /etc/portage/repos.conf/settingsproof.conf
# the image's own world entry names the image repo: take the plain atom while this repo provides the version
sed -i 's|^net-firewall/patronus::patronus-image$|net-firewall/patronus|' /var/lib/portage/world
PATRONUS_IMAGE_PAYLOAD=$P NOCOLOR=true emerge --color=n -1 --usepkg=n --getbinpkg=n "=net-firewall/patronus-$v::settingsproof" > /root/emerge-settings.log 2>&1 \
    || { tail -40 /root/emerge-settings.log >&2; ebuild "$R/net-firewall/patronus/patronus-$v.ebuild" depend 2>&1 | head -30 >&2; exit 1; }
G
new_product=$(guest 'portageq best_version / net-firewall/patronus')
[[ $new_product == *"$newver"* ]] || { echo "the payload did not install: $new_product" >&2; exit 1; }
check "upgraded to $new_product (package merge ran the configuration merge)"
if [[ -n ${SETTINGS_CONTROL:-} ]]; then # control run: main without the settings change; only the ruleset it renders is wanted
    reboot_guest
    capture "$work/upgraded"
    check "control: upgraded main, rebooted, captured the ruleset"
    exit 0
fi
# the DB has the values, the history says who, the old file still carries its key
guest bash -s <<'G'
set -eu
db=/var/lib/patronus/config.db
q() { python3 - "$db" "$1" <<'PY'
import sqlite3,sys
c=sqlite3.connect("file:%s?mode=ro"%sys.argv[1],uri=True)
for r in c.execute(sys.argv[2]): print("|".join("" if x is None else str(x) for x in r))
PY
}
test "$(q "select value from system_config where key='web.extra_https_ports'")" = 9443
test "$(q "select value from system_config where key='update.channel'")" = testing
q "select value from system_config where key='auth.admin_groups'" | grep labops >/dev/null
q "select changed_by from setting_history where key='web.extra_https_ports'" | grep '^import:' >/dev/null
test "$(q "select count(*) from setting_history")" -ge 4
G
check 'old file values are in the database once (web.*, update.*, auth.*) with history rows "import:<file>"'

# ---- 3. reboot, compare -----------------------------------------------------------------------------------------------------
reboot_guest
capture "$work/upgraded"
compare_after "$work/before" "$work/upgraded" 'after the upgrade reboot' || exit 1
check 'after the upgrade reboot: effective settings, nft ruleset, routes and both web ports are identical to before'
guest bash -s <<'G'
set -eu
# one clear warning about the keys the files still carry (the log lives where the init puts it)
n=$( { journalctl -u patronus-web --no-pager 2>/dev/null; cat /var/log/messages /var/log/patronus/*.log 2>/dev/null; } | grep -c 'ignored: the setting' || true)
echo "warning lines: $n" >&2
G
# new function on the live box: edit a setting through the API, see who, put it back
guest bash -s -- "$webuser" "$webpass" <<'G'
set -eu
u=$1; p=$2; jar=$(mktemp)
curl -ksS -m 10 -c $jar -o /dev/null -H 'content-type: application/json' -d "{\"username\":\"$u\",\"password\":\"$p\"}" https://127.0.0.1/api/auth/login
api() { curl -ksS -m 10 -b $jar -H 'content-type: application/json' "$@"; }
api -X PUT -d '{"value":"labnoc,labview"}' https://127.0.0.1/api/system/settings/auth.operator_groups | grep '"ok":true' >/dev/null
api https://127.0.0.1/api/system/settings/auth.operator_groups/history > /tmp/h.json
U=$u python3 - <<'PY'
import json, os
h = json.load(open("/tmp/h.json"))["history"]
assert h[0]["changed_by"] == os.environ["U"], h[0]
assert h[0]["old_value"] == "labnoc" and h[0]["new_value"] == "labnoc,labview", h[0]
PY
id=$(python3 -c 'import json; print(json.load(open("/tmp/h.json"))["history"][0]["id"])')
api -X POST -d "{\"id\":$id}" https://127.0.0.1/api/system/settings/auth.operator_groups/revert | grep '"value":"labnoc"' >/dev/null
api -X PUT -d '{"value":""}' https://127.0.0.1/api/system/settings/auth.admin_groups | grep -i 'must not be empty' >/dev/null
G
check 'API: edit auth.operator_groups, the history names who and the old value, revert puts it back, an empty admin list is refused'

# ---- 4. the way back: the previous binaries on the new database and merged files ---------------------------------------------
guest bash -s <<'G'
set -eu
case $(cat /proc/1/comm) in
  systemd) systemctl stop patronus-web patronus-applyd ;;
  *) rc-service patronus-web stop; rc-service patronus-applyd stop ;;
esac
cp -a /root/old-bin/patronus-cli /root/old-bin/patronus-web /usr/bin/
G
reboot_guest
capture "$work/rolled-back"
diff -u "$work/before" "$work/rolled-back" || { echo 'effective settings, ruleset or routes differ with the previous binaries on the upgraded data' >&2; exit 1; }
check 'rollback: the previous binaries on the upgraded database and merged files give the identical effective settings, ruleset, routes and ports'
