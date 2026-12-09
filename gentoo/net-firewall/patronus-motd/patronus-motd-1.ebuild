# Copyright 2026 Gentoo Authors
# Distributed under the terms of the GNU General Public License v3

EAPI=8

DESCRIPTION="Patronus login message (live facts) and pre-login notice for ssh and the console"
HOMEPAGE="https://patronus.errant.solutions/"
S="${WORKDIR}"

LICENSE="GPL-3+"
SLOT="0"
KEYWORDS="amd64 arm64 riscv"

# files/patronus-motd is the same file the embedded images ship (ci/embedded-common/patronus-motd; gentoo/live-iso/project/tests
# asserts the two stay identical), so both tiers print the same message from the same code.
RDEPEND="net-misc/openssh sys-apps/coreutils sys-apps/gawk sys-apps/iproute2"

src_install() {
	exeinto /usr/libexec/patronus
	newexe "${FILESDIR}/patronus-motd" motd
	insinto /etc
	doins "${FILESDIR}/issue.net"
	insinto /etc/profile.d
	newins "${FILESDIR}/profile-motd.sh" patronus-motd.sh
	insinto /etc/ssh/sshd_config.d
	doins "${FILESDIR}/10-patronus-banner.conf"
	newinitd "${FILESDIR}/motd.initd" patronus-motd
	insinto /usr/lib/systemd/system
	newins "${FILESDIR}/motd.service" patronus-motd.service
	# Enable the boot writer on systemd installs the way the embedded tier does (install-motd): without it the installer's static
	# /etc/motd is never emptied on a systemd full-tier system (installed-firstrun issue-live-and-motd-empty).
	dosym ../patronus-motd.service /usr/lib/systemd/system/multi-user.target.wants/patronus-motd.service
}

pkg_postinst() {
	# take effect without a reboot and without touching a running session: write /etc/issue, empty a static /etc/motd, and ask sshd
	# to re-read its configuration (SIGHUP keeps the open sessions). Never fails the merge.
	if [[ -z ${ROOT} ]]; then
		"${EPREFIX}/usr/libexec/patronus/motd" boot || true
		if [[ -x /etc/init.d/sshd ]] && /etc/init.d/sshd --quiet status >/dev/null 2>&1; then
			/usr/sbin/sshd -t && /etc/init.d/sshd --quiet reload || ewarn "sshd configuration test failed: not reloaded"
		fi
		if [[ -x /etc/init.d/patronus-motd ]] && [[ -d /run/openrc ]]; then
			rc-update -q add patronus-motd default || true
		fi
	fi
}
