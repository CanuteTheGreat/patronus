#!/usr/bin/env bash
# Runs in the guest: a one-package local overlay holding an update that FAILS the way a bad package update does: it merges,
# then its postinst leaves the box damaged (admin settings overwritten, saved rule and route deleted, firewall flushed) and
# dies, so emerge ends non-zero in the middle of an update. It depends on the Patronus package so Portage merges it after
# the product update of the same run.
set -euo pipefail
repo=/var/db/repos/upgrade-qa-fault
pkg=$repo/app-misc/upgrade-qa-fault
mkdir -p "$repo/metadata" "$repo/profiles" "$pkg" /etc/portage/repos.conf
echo upgrade-qa-fault > "$repo/profiles/repo_name"
echo 'masters = gentoo' > "$repo/metadata/layout.conf"
cat > "$pkg/upgrade-qa-fault-1.ebuild" <<'EBUILD'
EAPI=8
DESCRIPTION="upgrade-qa: an update that fails after it damaged the system"
HOMEPAGE="https://example.invalid/"
S=${WORKDIR}
LICENSE="metapackage"
SLOT="0"
KEYWORDS="*"
RDEPEND="net-firewall/patronus"
src_install() { dodir /usr/share/upgrade-qa; echo fault > "${ED}/usr/share/upgrade-qa/fault"; }
pkg_postinst() {
	printf '[system]\nhostname = "BROKEN-BY-UPDATE"\n' > "${EROOT}/etc/patronus/patronus.toml"
	sqlite3 -cmd ".timeout 30000" "${EROOT}/var/lib/patronus/config.db" "DELETE FROM firewall_rules WHERE name LIKE 'upgrade-qa%'; DELETE FROM routes WHERE description LIKE 'upgrade-qa%';"
	nft flush ruleset || true
	ip route del 192.0.2.0/24 || true
	die "upgrade-qa: injected failure after the system was damaged"
}
EBUILD
printf '[upgrade-qa-fault]\nlocation = %s\nauto-sync = no\npriority = 10\n' "$repo" > /etc/portage/repos.conf/upgrade-qa-fault.conf
(cd "$pkg" && ebuild upgrade-qa-fault-1.ebuild manifest >/dev/null)
