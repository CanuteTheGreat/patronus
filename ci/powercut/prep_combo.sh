#!/bin/bash
# prep_combo.sh COMBO: runs in the combo's box container. From the installed disk (out/COMBO/target.qcow2) to base1.raw (the published ISO's system with a
# synced Portage tree and version X installed by real Portage), then base2.raw (settings, mirrors, key; mkbase.py) and base3.raw (@world done; mkbase3.py).
set -euo pipefail
PS4='+ prep_combo: '; set -x
C=$1; O=/w/out/$C; P=/w/src/ci/powercut
K="-i $O/test_key -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -q"; G=root@10.77.0.1
command -v git >/dev/null || { apt-get update -qq >/dev/null; apt-get install -y -qq git >/dev/null; }
# the "mirrors" of the test: the overlay over git://, the binhost over http (guest: 10.0.2.2 = this container's loopback)
# (daemons detached with their own stdio: a pipe the caller reads, like `| tail`, must see the end of this script)
pgrep -f '[g]it daemon' >/dev/null || (setsid git daemon --reuseaddr --base-path=/w --export-all --listen=127.0.0.1 --port=9418 /w >/dev/null 2>&1 < /dev/null &)
pgrep -f '[h]ttp.server 8000' >/dev/null || (cd /w && setsid python3 -m http.server 8000 --bind 127.0.0.1 >/dev/null 2>&1 < /dev/null &)
mkdir -p /w/guest-scripts; cp $P/guest_*.sh /w/src/ci/upgrade-path/seed-settings.sh /w/src/ci/upgrade-path/settings-state.sh /w/guest-scripts/
[ -f $O/base0.raw ] || qemu-img convert -f qcow2 -O raw -S 4096 $O/target.qcow2 $O/base0.raw
rm -rf $O/run; mkdir -p $O/run
python3 $P/pcvm.py up $O/run $O/base0.raw $O/OVMF_VARS.fd $O/test_key
for i in $(seq 1 120); do ssh $K -o ConnectTimeout=5 $G true 2>/dev/null && break; sleep 5; done
sleep 30
# (run 70226, 70435) the sync of the Gentoo tree goes to a public mirror and fails now and then (run 70226: rc=1 after 10 min, a half tree, "profile is invalid"):
# up to 4 tries (rsync continues where the last one stopped); a tree that still does not sync is a failure with the log, not a silent go-on
sync_ok=0
for t in 1 2 3 4; do
  ssh $K $G 'emerge --sync > /root/sync.log 2>&1; echo rc=$? >> /root/sync.log' || true
  if ssh $K $G '[ "$(tail -n 1 /root/sync.log)" = rc=0 ] && ! emerge --info 2>&1 | grep "profile is invalid" >/dev/null'; then sync_ok=1; break; fi
  echo "sync try $t failed:"; ssh $K $G 'tail -n 15 /root/sync.log' || true
  sleep $((t * 30))
done
[ "$sync_ok" = 1 ] || { echo "emerge --sync failed 4 times"; exit 1; }
ssh $K $G 'tail -n 3 /root/sync.log; du -sh /var/db/repos/gentoo'
ssh $K $G 'mkdir -p /root/payX /root/payY'
tar -C /w/payload-X -c . | ssh $K $G 'tar -x -C /root/payX'
tar -C /w/payload-Y -c . | ssh $K $G 'tar -x -C /root/payY'
tar -C /w/guest-scripts -c . | ssh $K $G 'rm -rf /root/pc; mkdir /root/pc; tar -x -C /root/pc'
ssh $K $G 'bash /root/pc/guest_x.sh'
ssh $K $G 'sync; poweroff' || true
for i in $(seq 1 60); do ps -eo stat,comm | grep -v '^Z' | grep qemu >/dev/null || break; sleep 3; done
sleep 3
rm -f $O/base1.raw
qemu-img convert -f raw -O raw -S 4096 "nbd+unix:///?socket=$O/run/nbd.sock" $O/base1.raw
python3 $P/pcvm.py down $O/run
pkill -f '[l]ossy_nbd' || true
rm -rf $O/run $O/base0.raw
python3 -u $P/mkbase.py $C 2>&1 | tee $O/mkbase.log
python3 -u $P/mkbase3.py $C 2>&1 | tee $O/mkbase3.log
rm -f $O/base1.raw
echo PREP-DONE
