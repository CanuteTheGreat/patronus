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
# -r11: GitHub fallback repo next to every binhost repo on the main address (ctg-binhost-fallback, from pkg_postinst).
# -r3: the console menu's network pieces reach installed boxes through this normal emerge (no new image): files/net/{netdiag,netfix,consolemenu}.py
# are byte-identical to gentoo/live-iso/common/overlay/usr/lib/live-installer/liveinst/ (project/tests/test_patronus_netfix.py fails when they
# differ) plus the live-netfix boot service (OpenRC script + systemd unit), enabled in pkg_postinst. Port probes, option 2 that sticks, option 16.
# -r9 also ships netlayout.py: consolemenu.py imports it (since the Horcrux sync that made the management link a bond/VLAN layout) and -r8 did not
# ship it, so every box updated with `emerge @world` booted with live-netfix.service failed and the console menu dead (ImportError: cannot import
# name 'netlayout'). Found by ci/upgrade-path (previous published nightly -> @world); test_patronus_netfix.py now checks that every liveinst module
# the shipped files import is shipped too.
# -r12 also ships initsys.py: consolemenu.py imports it (the Horcrux sync of 2026-12-19) and -r11 did not, so netfix (live-netfix.service, and the
# postinst run below) died with "cannot import name 'initsys' from 'liveinst'" on a box installed from an image older than that sync (run 65727). The
# test now computes the import closure of the shipped files; the only module it may leave to the image is system.py (always there, it is the installer).
RDEPEND="net-misc/openssh sys-apps/coreutils sys-apps/gawk sys-apps/iproute2"

src_install() {
	exeinto /usr/libexec/patronus
	doexe "${FILESDIR}/ctg-binhost-fallback"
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
	# network safety net + console menu (see -r3 above); the installer's other modules stay as the image shipped them
	insinto /usr/lib/live-installer/liveinst
	doins "${FILESDIR}"/net/netdiag.py "${FILESDIR}"/net/netfix.py "${FILESDIR}"/net/netlayout.py "${FILESDIR}"/net/initsys.py "${FILESDIR}"/net/consolemenu.py
	newinitd "${FILESDIR}/net/live-netfix.initd" live-netfix
	insinto /usr/lib/systemd/system
	doins "${FILESDIR}/net/live-netfix.service"
	dosym ../live-netfix.service /usr/lib/systemd/system/multi-user.target.wants/live-netfix.service
	dosym ../patronus-motd.service /usr/lib/systemd/system/multi-user.target.wants/patronus-motd.service
}

pkg_postinst() {
	# Not about the motd: this tiny package is on every installed Patronus (net-firewall/patronus depends on it), so it carries the one-shot
	# binhost URL repair. The binhost is https://binhost.errant.solutions (public product infrastructure lives on errant.solutions).
	# Backblaze B2 (suspended for good 2026-12-16) and the first home name binhost.canutethegreat.com (a temporary redirect until
	# ~2027-03-17) are re-pointed in the binrepos.conf files a rootfs baked in; idempotent, never fails the merge.
	local f n=0 old new='https://binhost.errant.solutions'
	for f in "${EROOT}"/etc/portage/binrepos.conf/*.conf; do
		[[ -f ${f} ]] || continue
		for old in 'https://f002.backblazeb2.com/file/ctg-binhost' 'https://binhost.canutethegreat.com'; do
			grep -q "${old}" "${f}" || continue
			sed -i "s#${old}#${new}#g" "${f}" && (( n++ ))
		done
	done
	(( n )) && elog "binhost: ${n} binrepos.conf file(s) now point at ${new}"
	# second home: a GitHub release-file copy of every lane, used by Portage only when the main address cannot deliver (no hand edit needed)
	"${EROOT}"/usr/libexec/patronus/ctg-binhost-fallback "${EROOT}"/etc/portage/binrepos.conf || true
	# take effect without a reboot and without touching a running session: write /etc/issue, empty a static /etc/motd, and ask sshd
	# to re-read its configuration (SIGHUP keeps the open sessions). Never fails the merge.
	if [[ -z ${ROOT} ]]; then
		"${EPREFIX}/usr/libexec/patronus/motd" boot || true
		if [[ -x /etc/init.d/sshd ]] && /etc/init.d/sshd --quiet status >/dev/null 2>&1; then
			/usr/sbin/sshd -t && /etc/init.d/sshd --quiet reload || ewarn "sshd configuration test failed: not reloaded"
		fi
		# the network repair pass runs from the next boot on; run it once now so dhcpcd.conf is right before the next dhcpcd restart
		if [[ -x /etc/init.d/live-netfix ]] && [[ -d /run/openrc ]]; then
			rc-update -q add live-netfix boot || true
		fi
		PYTHONPATH=/usr/lib/live-installer python3 -m liveinst.netfix || true
		if [[ -x /etc/init.d/patronus-motd ]] && [[ -d /run/openrc ]]; then
			rc-update -q add patronus-motd default || true
		fi
	fi
}
