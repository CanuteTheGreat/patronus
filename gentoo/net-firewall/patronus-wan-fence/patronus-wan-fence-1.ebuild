# Copyright 2026 Gentoo Authors
# Distributed under the terms of the GNU General Public License v3

EAPI=8
DESCRIPTION="Host-side bridge filter for a pair of Patronus WAN taps"
HOMEPAGE="https://patronus.errant.solutions/"
S="${WORKDIR}"
LICENSE="GPL-3+"
SLOT="0"
KEYWORDS="~amd64 ~arm64"
RDEPEND="dev-lang/python net-firewall/nftables sys-apps/util-linux sys-apps/coreutils"

src_install() {
	dosbin "${FILESDIR}/patronus-wan-fence"
	dosbin "${FILESDIR}/patronus-wan-arbiter"
	dosbin "${FILESDIR}/patronus-wan-observe"
}
