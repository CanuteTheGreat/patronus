#!/bin/bash
# mkbase.sh BINDIR   Make the lab's ONE base image on the KVM host, from the published image and the package of the commit under test. No hand-made image.
#   BINDIR  directory with patronus-cli and patronus-web built from the commit under test (target/debug or target/release)
# Run on the machine that holds the repo checkout of that commit (HEAD = the commit under test); it copies what is needed to the host work dir W
# (default: the dir in ~/.habench.path on the host) and runs tools/vmtest/scenarios/habench_base.py there as a system.slice unit (the host caps ssh sessions at 2 GB).
# Result: $W/img/base.qcow2, $W/lab/labkey (the root key the image accepts), $W/img/base.info (published image sha256, commit, package version).
# Disk: about 8 GB for the base; the downloaded ISO (2 GB) is deleted afterwards unless KEEP_ISO=1.
set -euo pipefail
BIN=${1:?bindir}; HOST=${LAB_HOST:-rw-man-06}; REPO=$(git rev-parse --show-toplevel); HERE=$REPO/ci/habench/lab
W=${W:-$(ssh $HOST 'cat ~/.habench.path')}
URL=${ISO_URL:-https://github.com/CanuteTheGreat/patronus/releases/download/daily/patronus-server-openrc-daily-x86_64.iso}
sha=$(git -C "$REPO" rev-parse HEAD)
echo "commit $sha; host $HOST; work dir $W"
ver=$("$HERE/mkpkg.sh" "$BIN" /tmp/habench-payload-$$.tar HEAD)
ssh $HOST "mkdir -p $W/dl $W/img $W/lab $W/vmtest; df -h $W | tail -1"
rsync -rlpz --no-g --no-o "$REPO/tools/vmtest/" $HOST:$W/vmtest/
scp -q /tmp/habench-payload-$$.tar $HOST:$W/dl/payload.tar; rm -f /tmp/habench-payload-$$.tar
scp -q "$REPO/gentoo/live-iso/project/image/patronus-image.ebuild" $HOST:$W/dl/patronus-image.ebuild
ssh $HOST "set -e; cd $W/dl
  curl -fsSL --retry 3 -o iso.sha256 ${URL}.sha256; want=\$(cut -d' ' -f1 iso.sha256)
  [ -s patronus.iso ] && [ \"\$(sha256sum patronus.iso | cut -d' ' -f1)\" = \"\$want\" ] || { curl -fsSL --retry 3 -o patronus.iso $URL; [ \"\$(sha256sum patronus.iso | cut -d' ' -f1)\" = \"\$want\" ]; }
  echo \"published image sha256 \$want\"
  rm -rf $W/vmout-base $W/keydir
  sudo systemd-run -q --wait --unit=hb-mkbase --collect --slice=system.slice --uid=\$(id -u) --gid=\$(id -g) -p SupplementaryGroups=\$(stat -c %G /dev/kvm) -p WorkingDirectory=$W/vmtest \
    -E VMTEST_CACHE=$W/vmcache -E HOME=\$HOME python3 -u -m vmtest run scenarios/habench_base.py --keep-disks --out $W/vmout-base \
    --arg iso=$W/dl/patronus.iso --arg payload=$W/dl/payload.tar --arg template=$W/dl/patronus-image.ebuild --arg version=$ver --arg keydir=$W/keydir > $W/mkbase.log 2>&1 || { tail -30 $W/mkbase.log; exit 1; }
  tail -3 $W/mkbase.log
  qemu-img convert -O qcow2 $W/vmout-base/fw/disk0.qcow2 $W/img/base.qcow2.new && mv $W/img/base.qcow2.new $W/img/base.qcow2
  install -m600 $W/keydir/key $W/lab/labkey
  printf 'published_image_sha256=%s\ncommit=%s\npackage=%s\nbuilt=%s\n' \"\$want\" $sha $ver \"\$(date -u +%FT%TZ)\" > $W/img/base.info
  rm -rf $W/vmout-base $W/keydir; [ -n \"\${KEEP_ISO:-}\" ] || rm -f patronus.iso
  ls -la $W/img; cat $W/img/base.info"
