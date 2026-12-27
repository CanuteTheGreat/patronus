#!/usr/bin/env bash
# Runs in a freshly installed guest whose Portage tree is synced and whose payload dirs /root/payX and /root/payY are staged:
# installs version X (the branch build) through the image's own ebuild, with real Portage, and leaves the ebuild repository removed.
set -euo pipefail
X=0.2.0_p202612270100; Y=0.2.0_p202612270200
patronus update set --track daily --updates all 2>&1 | tail -1
patronus update configure 2>&1 | tail -1
for p in X Y; do rm -rf /var/tmp/pcpay$p; cp -a /root/pay$p /var/tmp/pcpay$p; chmod -R a+rX /var/tmp/pcpay$p; done
rm -rf /var/db/repos/patronus
git clone -q --depth 1 git://10.0.2.2:9418/overlay.git /var/db/repos/patronus
mkdir -p /usr/share/patronus-image
ln -sfn /var/tmp/pcpayX /usr/share/patronus-image/payload
FEATURES="-binpkg-request-signature" emerge --ask=n --color=n -1 --buildpkg=n --usepkg=n --getbinpkg=n --nodeps --autounmask=n =net-firewall/patronus-$X 2>&1 | tail -4
rm -f /usr/share/patronus-image/payload
portageq best_version / net-firewall/patronus
