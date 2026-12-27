#!/bin/bash
# refresh.sh NAME (on the host of the boxes, in the powercut work dir): bring the four baselines and the packages up to the payload payload-NAME
# (a new build of the engine): payloads, LX2/LX3 layers (reinstall of the new X), the signed packages Y and the bad versions. At most 3 VMs at once.
set -uo pipefail
N=$1; W=$HOME/agent-workdir/powercut; cd "$W"
bash src/ci/powercut/make_payloads.sh payload-X payload-$N payloads-$N
for sc in never-boots no-network selftest-fails; do
  docker exec pc-box-systemd-zfs bash /w/src/ci/powercut/make_bad_payload.sh /w/payloads-$N/payload-X /w/payloads-$N/bad-$sc $sc > /dev/null
done
re() {  # combo
  local c=$1 pre
  case $c in systemd-zfs) pre=/w/out/$c/base2.raw+/w/out/$c/L3n.raw;; *) pre=/w/out/$c/base2.raw+/w/out/$c/L3.raw;; esac
  docker run --rm -v $W/out/$c:/d alpine sh -c "rm -rf /d/reinstall /d/LX*.raw /d/campaign* /d/scenarios /d/builder /d/re*.log"
  docker exec pc-box-$c bash -c "bash /w/src/ci/powercut/serve_new.sh >/dev/null; cd /w/src/ci/powercut && python3 -u reinstall_x.py $c /w/out/$c/base2.raw /w/out/$c/LX2.raw /w/payloads-$N/payload-X > /w/out/$c/re2.log 2>&1; python3 -u reinstall_x.py $c $pre /w/out/$c/LX3.raw /w/payloads-$N/payload-X > /w/out/$c/re3.log 2>&1"
}
re systemd-zfs & re openrc-zfs & re openrc-xfs & wait
re systemd-xfs &
docker exec pc-box-systemd-zfs bash -c "cd /w/src/ci/powercut && export PC_BASE=/w/out/systemd-zfs/base2.raw+/w/out/systemd-zfs/L3n.raw+/w/out/systemd-zfs/LX3.raw && python3 -u build_binpkg.py systemd-zfs 0.2.0_p202612270200 /w/payloads-$N/payload-Y overlay /w/binhost2/amd64 > /w/out/systemd-zfs/bb-Y.log 2>&1; for sc in never-boots:0.2.0_p202612270301 no-network:0.2.0_p202612270302 selftest-fails:0.2.0_p202612270303; do n=\${sc%%:*}; v=\${sc##*:}; python3 -u build_binpkg.py systemd-zfs \$v /w/payloads-$N/bad-\$n overlay-\$n /w/binhost-\$n/amd64 > /w/out/systemd-zfs/bb-\$n.log 2>&1; done"
wait
echo REFRESH-DONE
