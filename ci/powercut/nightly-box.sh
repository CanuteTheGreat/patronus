#!/bin/bash
# nightly-box.sh INIT FS: the small power-cut test of the nightly run, inside the box (Dockerfile). The box has /w (work), /w/src (this tree),
# /w/iso/INIT.iso (the published baseline image), /w/payload-pub (the newest published payload) and /w/payload-built (this tree's programs).
#   1. install the published image on a fresh disk (the harness of gentoo/live-iso), synced Portage tree, version X (this tree's build) installed with real Portage
#   2. the saved settings, the update settings (safe_swap on), the mirrors of the test; @world updated once, so the cuts spend their time where the engine works
#   3. SIX power cuts (POWERCUT_CUTS) (kill -9 of QEMU on a disk that loses what was never flushed) in the merge, in the verification and in the first boot
#   4. the three bad versions: never boots, boots without network, fails its own self-test: the machine has to be back on X without anyone touching it
# Exits 1 when a cut was not survived or a bad version was not taken back. Evidence: /w/out/COMBO/{campaign,scenarios}/*.json
set -Eeuo pipefail
# No exit of this script is silent (run 74213 and 70435: an exit 1 right after PREP-DONE and no line saying why): the ERR trap names the phase, the line and
# the command of the failing statement, the EXIT trap says it again for every non-zero exit (an explicit `exit 1`, a signal) and names the last command.
PHASE=start
phase() { PHASE=$1; echo "$(date +%T) phase: $1"; }
trap 'rc=$?; echo "NIGHTLY-BOX-FAIL rc=$rc phase=\"$PHASE\" line=${BASH_LINENO[0]} command: $BASH_COMMAND" >&2' ERR
trap 'rc=$?; [ $rc = 0 ] || echo "NIGHTLY-BOX-EXIT rc=$rc phase=\"$PHASE\" line=$LINENO last command: $BASH_COMMAND" >&2' EXIT
init=$1; fs=$2; C=$init-$fs; O=/w/out/$C; P=/w/src/ci/powercut
mkdir -p $O /w/out/$C/campaign
# what the guests' consoles say, when it changes: a stall must show which guest stopped where (the last line of each serial log, every 30 s)
( trap - ERR; declare -A seen; while sleep 30; do for f in /w/out/$C/*/serial.log; do [ -f "$f" ] || continue; sz=$(stat -c %s "$f"); [ "${seen[$f]:-}" = "$sz" ] && continue; seen[$f]=$sz; echo "$(date +%T) console ${f#/w/out/$C/}: $(tail -n 1 "$f" | tr -d '\r' | cut -c1-200)"; done; done ) &
# (a hand run that kept its work directory resumes: each step is skipped when its result is there)
phase "install the published image"
if [ ! -s $O/target.qcow2 ]; then
echo "::group::install the published image ($init, $fs)"
python3 /w/src/gentoo/live-iso/common/qemu-test.py --iso /w/iso/$init.iso --project patronus --mode uefi --media usb --flow auto --fs $fs --zfs-raid single \
    --init $init --mem 5120 --disk-gb 20 --install-only --keep-disks --out $O > $O/install.log 2>&1 || { tail -n 40 $O/install.log; exit 1; }
echo "::endgroup::"
fi
phase "payloads X and Y"
# the two packages the test updates between, from this tree's build
bash $P/make_payloads.sh /w/payload-pub /w/payload-built /w/payloads
mkdir -p /w/payload-X /w/payload-Y; cp -a /w/payloads/payload-X/. /w/payload-X/; cp -a /w/payloads/payload-Y/. /w/payload-Y/
# the mirrors: an overlay (git://) with the ebuilds of X, Y and the bad versions, a signed binary-package host (http://), a key
phase "mirrors"
[ -d /w/overlay.git ] || bash $P/nightly-mirrors.sh
# install: Portage tree, version X, then base2 (settings, mirrors, key), base3 (@world done)
phase "prep (install of X, base1-3)"
if [ ! -f $O/base3.raw ]; then
  # (not through a pipe: a daemon or VM of the prep that keeps the pipe open would keep a reader waiting after PREP-DONE: run 68670 stood still there for 45 min)
  bash $P/prep_combo.sh $C > $O/prep.log 2>&1 < /dev/null & pp=$!
  # (the tail only shows the log: its own status is of no interest, and a status of 1 of it must not end this script without a word)
  tail -n +1 -F --pid=$pp $O/prep.log 2>/dev/null || echo "(tail of prep.log ended with rc=$?)"
  prc=0; wait $pp || prc=$?
  [ $prc = 0 ] || { echo "prep_combo failed rc=$prc"; exit 1; }
fi
[ -f $O/base3.raw ] || { echo "prep_combo ended without $O/base3.raw:"; ls -la $O; exit 1; }
phase "servers and guest scripts"
# the servers of the test (a resumed run did not go through prep_combo.sh, which starts them) and the scripts the guests get
pgrep -f '[g]it daemon' >/dev/null || (setsid git daemon --reuseaddr --base-path=/w --export-all --listen=127.0.0.1 --port=9418 /w >/dev/null 2>&1 < /dev/null &)
pgrep -f '[h]ttp.server 8000' >/dev/null || (cd /w && setsid python3 -m http.server 8000 --bind 127.0.0.1 >/dev/null 2>&1 < /dev/null &)
mkdir -p /w/guest-scripts; cp $P/guest_*.sh /w/src/ci/upgrade-path/seed-settings.sh /w/src/ci/upgrade-path/settings-state.sh /w/guest-scripts/
# the packages: Y and the three bad versions (signed with the test key), built by the guest's own Portage
export PC_BASE=$O/base3.raw
phase "packages Y and the three bad versions"
 python3 -u $P/build_binpkg.py $C 0.2.0_p202612270200 /w/payload-Y overlay /w/binhost/amd64
bash $P/mk_overlays.sh >/dev/null
for sc in never-boots no-network selftest-fails; do
  bash $P/make_bad_payload.sh /w/payload-X /w/payloads/bad-$sc $sc >/dev/null
  v=$(case $sc in never-boots) echo 0.2.0_p202612270301;; no-network) echo 0.2.0_p202612270302;; *) echo 0.2.0_p202612270303;; esac)
  python3 -u $P/build_binpkg.py $C $v /w/payloads/bad-$sc overlay-$sc /w/binhost-$sc/amd64
done
phase "power cuts"
echo "::group::power cuts"
python3 -u $P/campaign.py $C ${POWERCUT_CUTS:-6} --seed $((10#$(date +%j))) --only merge-late-and-post-install,verify-and-restart,first-boot
echo "::endgroup::"
phase "bad versions"
echo "::group::the bad versions"
python3 -u $P/scenarios.py $C never-boots no-network selftest-fails
echo "::endgroup::"
phase "verdict"
python3 -I - "$O" <<'PY'
import json, sys, glob
o = sys.argv[1]
s = json.load(open(f"{o}/campaign/summary.json"))
bad = [f"cut: {s['did_not_recover']} of {s['cuts']} did not recover"] if s["did_not_recover"] else []
for f in sorted(glob.glob(f"{o}/scenarios/scenario-*.json")):
    r = json.load(open(f))
    if not r.get("returned_to_old_version"):
        bad.append(f"scenario {r['scenario']}: not back on the old version ({r.get('error', r.get('final'))})")
print("RESULT", "FAIL: " + "; ".join(bad) if bad else "ok", flush=True)
sys.exit(1 if bad else 0)
PY
