#!/bin/bash
# settings-base.sh BINDIR   The base image of the settings-page lab, on the KVM host (rw-man-06), from the PUBLISHED image and the package of the commit under test
# (same recipe as ci/habench/lab/mkbase.sh, scenario tools/vmtest/scenarios/settings_base.py) PLUS what an update needs: the Portage tree stays, and the lab mirrors hold the
# newer packages the pair is updated to: S2 (the same commit, a day newer) and S3 (a version whose web service cannot start: its self-test fails after the install).
#   BINDIR  patronus-cli and patronus-web built from HEAD.   W = lab work dir on the host (required: never the shared ~/.habench.path)
# Result in $W: img/base.qcow2, lab/labkey, img/base.info, mirror/{overlay-good.git,overlay-bad.git,binhost/amd64}
set -euo pipefail
BIN=${1:?bindir}; HOST=${LAB_HOST:-rw-man-06}; W=${W:?W (work dir on the host)}; REPO=$(git rev-parse --show-toplevel); HERE=$REPO/ci/habench/lab
URL=${ISO_URL:-https://github.com/CanuteTheGreat/patronus/releases/download/daily/patronus-server-openrc-daily-x86_64.iso}
sha=$(git rev-parse HEAD); T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
ver=$("$HERE/mkpkg.sh" "$BIN" "$T/payload.tar" HEAD)           # 0.2.0_p<stamp>
stamp=${ver##*_p}; to=0.2.0_p$((stamp + 10000)); bad=0.2.0_p$((stamp + 20000))
mkdir -p "$T/good" "$T/bad"; tar -C "$T/good" -xf "$T/payload.tar"
sed -i -e "s/^PATRONUS_BUILD_EPOCH=.*/PATRONUS_BUILD_EPOCH=$(( $(git log -1 --format=%ct) + 86400 ))/" "$T/good/buildinfo"
bash "$REPO/ci/powercut/make_bad_payload.sh" "$T/good" "$T/bad" selftest-fails
tar -C "$T/good" -cf "$T/payload-good.tar" .; tar -C "$T/bad" -cf "$T/payload-bad.tar" .
ssh $HOST "mkdir -p $W/dl $W/img $W/lab $W/vmtest $W/mirror; df -h $W | tail -1"
rsync -rlpz --no-g --no-o "$REPO/tools/vmtest/" $HOST:$W/vmtest/
rsync -rlpz --no-g --no-o "$HERE/" $HOST:$W/lab/
for f in payload payload-good payload-bad; do scp -q "$T/$f.tar" $HOST:$W/dl/$f.tar; done
scp -q "$REPO/gentoo/live-iso/project/image/patronus-image.ebuild" $HOST:$W/dl/patronus-image.ebuild
ssh $HOST "set -e; cd $W/dl
  curl -fsSL --retry 3 -o iso.sha256 ${URL}.sha256; want=\$(cut -d' ' -f1 iso.sha256)
  [ -s patronus.iso ] && [ \"\$(sha256sum patronus.iso | cut -d' ' -f1)\" = \"\$want\" ] || { curl -fsSL --retry 3 -o patronus.iso $URL; [ \"\$(sha256sum patronus.iso | cut -d' ' -f1)\" = \"\$want\" ]; }
  rm -rf $W/vmout-base $W/keydir
  sudo systemd-run -q --wait --unit=hs-mkbase --collect --slice=system.slice --uid=\$(id -u) --gid=\$(id -g) -p SupplementaryGroups=\$(stat -c %G /dev/kvm) -p WorkingDirectory=$W/vmtest \
    -E VMTEST_CACHE=$W/vmcache -E HOME=\$HOME python3 -u -m vmtest run scenarios/settings_base.py --keep-disks --out $W/vmout-base \
    --arg iso=$W/dl/patronus.iso --arg payload=$W/dl/payload.tar --arg payload_good=$W/dl/payload-good.tar --arg payload_bad=$W/dl/payload-bad.tar \
    --arg template=$W/dl/patronus-image.ebuild --arg version=$ver --arg to_version=$to --arg bad_version=$bad --arg keydir=$W/keydir > $W/mkbase.log 2>&1 || { tail -30 $W/mkbase.log; exit 1; }
  tail -3 $W/mkbase.log
  qemu-img convert -O qcow2 $W/vmout-base/fw/disk0.qcow2 $W/img/base.qcow2.new && mv $W/img/base.qcow2.new $W/img/base.qcow2
  install -m600 $W/keydir/key $W/lab/labkey
  rm -rf $W/mirror/binhost && tar -C $W/mirror -xf $W/vmout-base/binhost.tar && mv $W/mirror/binhost/amd64/* $W/mirror/binhost/ && rmdir $W/mirror/binhost/amd64
  e=\$(sed -n 's/^PATRONUS_PAYLOAD_PUBLISHED=.*/&/p' $W/dl/patronus-image.ebuild | head -1); echo \"ebuild: \$e\"
  for kind in good bad; do
    v=\$([ \$kind = good ] && echo $to || echo $bad); d=$W/mirror/ovl-\$kind; rm -rf \$d $W/mirror/overlay-\$kind.git; mkdir -p \$d/profiles \$d/metadata \$d/net-firewall/patronus
    echo patronus > \$d/profiles/repo_name; printf 'masters = gentoo\nthin-manifests = true\n' > \$d/metadata/layout.conf
    cp $W/dl/patronus-image.ebuild \$d/net-firewall/patronus/patronus-\$v.ebuild
    (cd \$d && git init -q -b main && git add -A && git -c user.email=t@t -c user.name=t commit -qm \"lab overlay (\$kind): \$v\" && git clone -q --bare . $W/mirror/overlay-\$kind.git); rm -rf \$d
  done
  printf 'published_image_sha256=%s\ncommit=%s\npackage=%s\nupdate_to=%s\nbad=%s\nbuilt=%s\n' \"\$want\" $sha $ver $to $bad \"\$(date -u +%FT%TZ)\" > $W/img/base.info
  rm -rf $W/vmout-base $W/keydir; rm -f $W/dl/patronus.iso $W/dl/payload*.tar; ls -la $W/img $W/mirror; cat $W/img/base.info; df -h $W | tail -1"
