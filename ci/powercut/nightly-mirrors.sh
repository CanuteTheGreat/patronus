#!/bin/bash
# nightly-mirrors.sh (in the box): the test's own mirrors under /w: a binary-package signing key (pckey, public part binhost/pc-binhost.pub) and an overlay
# (ovl-src, bare repo overlay.git served by the box's git daemon) holding only the ebuilds of the two versions the test updates between:
# X = 0.2.0_p202612270100 (installed) and Y = 0.2.0_p202612270200. The ebuild is the published one with the payload taken from the local build.
set -euo pipefail
mkdir -p /w/binhost/amd64 /w/pckey; chmod 700 /w/pckey
export GNUPGHOME=/w/pckey
gpg --batch --passphrase '' --quick-generate-key pc-binhost ed25519 sign never >/dev/null 2>&1
gpg --batch --armor --export pc-binhost > /w/binhost/pc-binhost.pub
rm -rf /w/ovl-src /w/overlay.git
git clone -q --depth 1 "${PATRONUS_OVERLAY_URL:-https://github.com/CanuteTheGreat/patronus-overlay.git}" /w/ovl-src
cd /w/ovl-src; e=net-firewall/patronus
src=$(ls $e/patronus-*_p[0-9]*.ebuild | sort -V | tail -1)
sed -e 's/^PATRONUS_PAYLOAD_PUBLISHED="1"/PATRONUS_PAYLOAD_PUBLISHED=""/' "$src" | grep -v '^# payload-src' > /tmp/ebuild.tmpl
grep -c 'PATRONUS_PAYLOAD_PUBLISHED=""' /tmp/ebuild.tmpl >/dev/null
rm -f $e/patronus-*_p[0-9]*.ebuild
cp /tmp/ebuild.tmpl $e/patronus-0.2.0_p202612270100.ebuild
cp /tmp/ebuild.tmpl $e/patronus-0.2.0_p202612270200.ebuild
rm -rf .git && git init -q -b main && git add -A && git -c user.email=t@t -c user.name=t commit -qm "overlay of the power-cut test: versions X and Y"
git clone -q --bare . /w/overlay.git
echo "mirrors ready: $(ls $e | grep -c ebuild) ebuilds"
