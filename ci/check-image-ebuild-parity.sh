#!/usr/bin/env bash
# The installed Patronus image carries the product through Portage (gentoo/live-iso/project/image/patronus-image.ebuild, merged by
# /usr/libexec/project-image-packages), not through hand copies in the Dockerfile. Static gate against the old failure: the image
# lost every init script nobody had listed by hand (patronus-dhcpc: the setup wizard died with "service does not exist").
#   1. the image ebuild installs init scripts, units, timers by GLOB over the real ebuild's files/ directory (never a hand list)
#   2. Dockerfile.app stages the payload and no longer copies init scripts / units / config into / itself
#   3. project/setup.sh creates nothing by hand (no chmod of init scripts, groupadd, useradd): packages own it
#   4. the installer profile enables patronus-services (the second boot pass) and the files exist for both inits
#   5. both real ebuilds install patronus-services too (same service set as the image)
# Usage: ci/check-image-ebuild-parity.sh [repo-root]
set -euo pipefail
cd "${1:-$(dirname "$0")/..}"
P=gentoo/live-iso/project
F=gentoo/net-firewall/patronus/files
rc=0
bad() { echo "::error::[image-ebuild] $*"; rc=1; }

E=$P/image/patronus-image.ebuild
[ -f "$E" ] || bad "$E missing"
for g in 'files/\*\.initd' 'files/\*\.service' 'files/\*\.timer'; do
  grep -Eq "$g" "$E" || bad "$E does not install by glob over $g (a hand-kept list loses new service files)"
done
grep -q 'newconfd files/patronus.confd patronus' "$E" || bad "$E does not install /etc/conf.d/patronus"
grep -q 'pamd_mimic_system patronus auth account' "$E" || bad "$E does not install the patronus PAM service"

# updates of INSTALLED systems come from the same template (ci/payload-publish.sh): the published-version switch, the Portage-config step and
# the git dependency the overlay sync needs must stay in it
grep -q '^PATRONUS_PAYLOAD_PUBLISHED=""' "$E" || bad "$E lost the PATRONUS_PAYLOAD_PUBLISHED marker (ci/payload-publish.sh fills it in)"
grep -q 'patronus-cli update configure' "$E" || bad "$E does not write the update-channel Portage configuration in pkg_postinst"
grep -q 'dev-vcs/git' "$E" || bad "$E does not depend on dev-vcs/git (the overlay sync of an installed system needs it)"
grep -q "quickpkg" "$E" || bad "$E keeps no rollback binary package of the replaced version"
grep -q 'try-restart' "$E" && grep -q -e '--ifstarted restart' "$E" || bad "$E does not restart the web service and apply daemon after an upgrade (both inits)"
# configuration merge (docs/UPDATING.md "Configuration files"): the image ebuild (= the published package) ships the defaults outside
# CONFIG_PROTECT, records the merge base in pkg_preinst and merges in pkg_postinst before the service restart; the 9999 ebuild does the same
for e in "$E" gentoo/net-firewall/patronus/patronus-9999.ebuild; do
  grep -q '/usr/share/patronus/defaults' "$e" || bad "$e does not install the shipped defaults under /usr/share/patronus/defaults (the merge's theirs/base)"
  grep -q 'patronus-cli config merge' "$e" || bad "$e does not run patronus-cli config merge in pkg_postinst"
  grep -q 'var/lib/patronus/config-base' "$e" || bad "$e does not record the merge base in pkg_preinst"
done
if awk '/^pkg_postinst/{p=1} p&&/\/patronus-cli"? config merge/&&!m{m=NR} p&&/try-restart/&&!r{r=NR} END{exit !(m && r && m<r)}' "$E"; then :; else bad "$E: the config merge must run before the services restart in pkg_postinst"; fi
grep -q 'config merge' crates/patronus-network/src/sysops.rs || bad "the web UI / CLI update job (sysops apply_script) does not run the config merge"
! grep -q '^\[dhcp\]' $F/patronus.toml || bad "$F/patronus.toml has a [dhcp] section again: nothing reads it (the merge comments it out on existing systems)"
[ -x ci/payload-publish.sh ] && [ -f .forgejo/workflows/payload-nightly.yml ] || bad "ci/payload-publish.sh or .forgejo/workflows/payload-nightly.yml is missing"

# the boot-environment tool is patronus-be (horcrux-be only a symlink to it), installed by the image ebuild from the staged payload (an installed router gets
# it through a normal emerge update) and by both source ebuilds; the Docker build context must contain the two files the payload stage copies
grep -q 'dobin be/patronus-be' "$E" && grep -q 'dosym patronus-be /usr/bin/horcrux-be' "$E" || bad "$E does not install patronus-be (+ the horcrux-be compatibility symlink)"
for e in gentoo/net-firewall/patronus/patronus-9999.ebuild gentoo/net-firewall/patronus/patronus-0.2.0.ebuild; do
  grep -q 'dobin .*patronus-be' "$e" && grep -q 'dosym patronus-be /usr/bin/horcrux-be' "$e" || bad "$e does not install patronus-be (+ the horcrux-be symlink)"
done
[ -x $P/be/patronus-be ] || bad "$P/be/patronus-be is missing or not executable"
for f in '!gentoo/live-iso/project/be/patronus-be' '!gentoo/live-iso/common/overlay/usr/lib/live-installer/liveinst/be.py'; do
  grep -qxF "$f" $P/Dockerfile.app.dockerignore || bad "$P/Dockerfile.app.dockerignore does not re-include ${f#!} (the payload stage copies it)"
done
[ ! -e $P/overlay/usr/bin/patronus-be ] || bad "$P/overlay/usr/bin/patronus-be: the command is owned by the package (image ebuild), not the overlay"

D=$P/Dockerfile.app
grep -q '/usr/share/patronus-image' "$D" || bad "$D does not stage the payload under /usr/share/patronus-image"
if grep -Eq '^COPY .*(\.initd|\.service|\.confd|patronus\.toml|web-auth\.toml)' "$D"; then
  bad "$D copies product files into the image by hand: they must come from the package"
fi
grep -Eq 'cp .* /out/(etc|usr/lib/systemd)' "$D" && bad "$D copies files into /out/etc or /out/usr/lib/systemd by hand"

S=$P/setup.sh
grep -Eq '^[^#]*(chmod \+x /etc/init\.d|groupadd|useradd)' "$S" && bad "$S creates the user/group or fixes init-script modes by hand"
[ -x $P/overlay/usr/libexec/project-image-packages ] || bad "project-image-packages is missing or not executable"
grep -q 'project-image-packages' gentoo/live-iso/common/setup-rootfs.sh || bad "common/setup-rootfs.sh does not run /usr/libexec/project-image-packages"

H=$P/overlay/usr/libexec/project-image-packages
HCODE=$(grep -v '^[[:space:]]*#' "$H")
grep -Eq 'emerge .*--noreplace .*::patronus-image' <<<"$HCODE" && bad "$H records a repository-qualified atom in world (net-firewall/patronus::patronus-image pins the package to a deleted repository: every later upgrade from another repository is a slot conflict)"
grep -q 'echo net-firewall/patronus >> "$WORLD.new"' "$H" || bad "$H does not record the plain atom net-firewall/patronus in world (ci/test-image-world-atom.sh proves it against Portage)"
[ -x ci/test-image-world-atom.sh ] && [ -x ci/test-image-world-atom-inner.sh ] || bad "ci/test-image-world-atom.sh (+ -inner) is missing or not executable"

grep -Eq '^services = \[.*"patronus-services"' $P/overlay/etc/live-installer/profile.toml || bad "installer profile does not enable patronus-services"
[ -f "$F/patronus-services.initd" ] && [ -f "$F/patronus-services.service" ] || bad "patronus-services needs both an OpenRC script and a systemd unit"
for e in gentoo/net-firewall/patronus/patronus-9999.ebuild gentoo/net-firewall/patronus/patronus-0.2.0.ebuild; do
  grep -q 'patronus-services.initd' "$e" && grep -q 'patronus-services.service' "$e" || bad "$e does not install patronus-services for both inits"
done
[ $rc -eq 0 ] && echo "[image-ebuild] ok"
exit $rc
