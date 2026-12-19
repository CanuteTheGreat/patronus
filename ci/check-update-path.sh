#!/bin/bash
# Update-path drift check for an INSTALLED Patronus system (run it on the system, as root; read-only: only `emerge -p`, portageq, qlist):
#   ci/check-update-path.sh            prints PASS/FAIL per check, exit 1 on any FAIL
#   ssh <router> bash -s < ci/check-update-path.sh
# Used by the nightly upgrade-path gate inside the QEMU guest and as the standing check for the real routers. Requirement (Ron 2026-12-07): the
# normal Gentoo workflow (`emerge --sync`, `emerge -avuUND --with-bdeps=y @world`) is enough to stay current, no new image, no hand-built payload.
set -u
rc=0
ok()   { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; rc=1; }
chk()  { local what=$1; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else fail "$what"; fi; }

# 1. the product comes from an updatable repository (never a hand-synced local one) and is in @world as the plain atom
repos=$(portageq get_repos / 2>/dev/null | tr '\n' ' ')
case " $repos " in *" patronus "*) ok "repos.conf has the patronus overlay ($repos)" ;; *) fail "no patronus overlay in repos.conf (repositories: $repos)" ;; esac
for r in /var/db/pkg/net-firewall/patronus-[0-9]*/repository; do
  [ -e "$r" ] || continue
  from=$(cat "$r")
  case "$from" in patronus|patronus-image) ok "net-firewall/patronus installed from ::$from" ;; *) fail "net-firewall/patronus installed from ::$from (hand-built or local-only repository: re-merge it from the overlay/binhost)" ;; esac
done
if grep -x 'net-firewall/patronus' /var/lib/portage/world >/dev/null; then ok "world has the plain net-firewall/patronus atom"; else fail "world lacks net-firewall/patronus (or pins a repository)"; fi
if grep '^net-firewall/patronus::' /var/lib/portage/world >/dev/null; then fail "world pins net-firewall/patronus to a repository"; fi
for k in /etc/portage/repos.conf/kx-local.conf; do [ ! -e "$k" ] && ok "no hand-synced $k" || fail "$k exists: the product must not be updated through a local repository"; done
chk "git is installed (the overlay is a git repository)" test -x /usr/bin/git
chk "patronus update configure exists in the installed CLI" sh -c 'patronus-cli update --help | head -20 | grep configure'

# 2. binary packages: signed binhost configured and verified
sig=$(cat /etc/portage/binrepos.conf/* 2>/dev/null | grep -c '^verify-signature *= *true')
[ "$sig" -ge 1 ] && ok "binhost entries verify signatures ($sig)" || fail "no binrepos.conf entry with verify-signature = true"
[ -s /etc/portage/gnupg/pubring.kbx ] || [ -s /etc/portage/gnupg/pubring.gpg ] && ok "binpkg keyring present" || fail "no /etc/portage/gnupg keyring (getuto never ran: binary packages cannot be verified)"

# 3. the standard command resolves without any manual step
out=$(emerge -pvuUND --with-bdeps=y @world 2>&1); r=$?
[ "$r" = 0 ] && ok "emerge -pvuUND --with-bdeps=y @world resolves (exit 0)" || { fail "emerge -pvuUND @world exit $r"; echo "$out" | tail -25; }
case "$out" in *"[blocks"*|*"Multiple package instances"*|*"conflict"*) fail "blockers/slot conflicts in the world update"; echo "$out" | grep -E 'blocks|conflict' | head ;; *) ok "no blockers or slot conflicts" ;; esac
case "$out" in *"USE changes are necessary"*|*"keyword changes are necessary"*|*"license changes are necessary"*|*"mask changes are necessary"*) fail "the update needs manual USE/keyword/license/mask changes"; echo "$out" | grep -A4 'changes are necessary' | head -20 ;; *) ok "no manual USE/keyword/license/mask steps" ;; esac

# 4. config protection, services, boot
cp=$(portageq envvar CONFIG_PROTECT 2>/dev/null); case "$cp" in *"/etc"*) ok "CONFIG_PROTECT covers /etc" ;; *) fail "CONFIG_PROTECT does not cover /etc ($cp)" ;; esac
chk "etc-update or dispatch-conf is installed" sh -c 'command -v etc-update || command -v dispatch-conf'
# configuration merge: the shipped defaults are installed unprotected, the CLI can merge them, and no ._cfg file of ours is waiting
chk "patronus config merge exists in the installed CLI" sh -c 'patronus-cli config merge --help >/tmp/.cm-help && grep -q dry-run /tmp/.cm-help'
chk "shipped defaults are installed (/usr/share/patronus/defaults/patronus.toml)" test -s /usr/share/patronus/defaults/patronus.toml
chk "no unmerged ._cfg file of /etc/patronus" sh -c '! ls /etc/patronus/._cfg????_*.toml >/dev/null 2>&1'
chk "installkernel + dracut present (kernel updates regenerate initramfs and boot entries)" sh -c 'qlist -I sys-kernel/installkernel && qlist -I sys-kernel/dracut'
chk "kernel postinst hook for the boot entries" test -x /etc/kernel/postinst.d/91-patronus-boot-entry
exit $rc
