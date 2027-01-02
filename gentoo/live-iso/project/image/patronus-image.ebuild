# Copyright 2026 Gentoo Authors
# Distributed under the terms of the GNU General Public License v3

# net-firewall/patronus as installed on the Patronus live/installer image.
#
# The ISO build compiles the binaries in its application stage (a glibc older than Gentoo's, so they run on the live system)
# and stages them, together with this repository's own files/ directory, under /usr/share/patronus-image/payload. This ebuild
# installs that payload through Portage, so every file of the product (binaries, OpenRC scripts, systemd units, config, PAM
# service, state directories) is owned by a package on the installed system: `qfile`, `qcheck`, `emerge --depclean`, file
# collisions and later `emerge -1u net-firewall/patronus` (the web UI's updater) all work. Before this the image copied the
# files by hand, which silently lost the ones nobody listed (patronus-dhcpc: the setup wizard failed with "service does not
# exist" on the installed system).
#
# The init scripts and units are installed by GLOB over files/, never by a hand-kept list, so a service file added to the
# real ebuild's files/ directory lands on the image without touching this file (ci/check-image-ebuild-parity.sh).
#
# This file is a template with TWO uses, one source (so the image and the published updates cannot drift):
#  1. Image build: the application stage copies it to net-firewall/patronus/patronus-<version>_p<build>.ebuild in the image-local
#     repository and the payload comes from /usr/share/patronus-image/payload (no distfile, no network).
#  2. Updates for INSTALLED systems: ci/payload-publish.sh (nightly, .forgejo/workflows/payload-nightly.yml) publishes the same payload as
#     patronus-payload-<PV>-<arch>.tar.zst, fills in the two checksum lines below and commits the result as
#     net-firewall/patronus/patronus-<version>_p<YYYYMMDDHHMM>.ebuild (+ Manifest DIST lines) to the patronus-overlay repository.
#     `emerge --sync` (or the signed binpkg from the project binhost) then makes `emerge -avuUND @world` upgrade the product like any
#     other package. A 12-digit stamp is always newer than the 8-digit image stamps, so every installed image can reach it.
# The live ebuild in the overlay (patronus-9999 / 0.x) is what builds from source.

EAPI=8

inherit pam systemd

DESCRIPTION="Modern firewall and network security platform (prebuilt binaries of the Patronus live image)"
HOMEPAGE="https://patronus.errant.solutions/"

LICENSE="GPL-3+"
SLOT="0"
KEYWORDS="amd64 arm64 riscv"
# Set to 1 by ci/payload-publish.sh when it cuts a published version (empty in the image template). A published version fetches its
# payload, verified against the Manifest, for amd64 and arm64; riscv64 only exists as image builds with a local payload.
PATRONUS_PAYLOAD_PUBLISHED=""
PATRONUS_PAYLOAD_BASE="https://github.com/CanuteTheGreat/patronus/releases/download/daily"
if [[ -n ${PATRONUS_PAYLOAD_PUBLISHED} ]]; then
	KEYWORDS="amd64 arm64"
	SRC_URI="
		amd64? ( ${PATRONUS_PAYLOAD_BASE}/patronus-payload-${PV}-x86_64.tar.zst )
		arm64? ( ${PATRONUS_PAYLOAD_BASE}/patronus-payload-${PV}-aarch64.tar.zst )
	"
	BDEPEND="app-arch/zstd"
fi
# No init USE flags: the image ships BOTH init systems' files (the one it does not run is inert), whatever the profile's USE says. The
# image is built once per init variant from the same payload, and an installed system keeps both so a later switch needs no re-merge.

# Prebuilt, already stripped; there is nothing to fetch.
RESTRICT="strip mirror"
QA_PREBUILT="usr/bin/patronus-cli usr/bin/patronus-web usr/bin/patronus-install usr/bin/horcrux-guest-agent"

IUSE="ha"
RDEPEND="
	ha? ( net-misc/iputils net-misc/openssh sys-process/procps sys-cluster/keepalived net-firewall/conntrack-tools )
	dev-vcs/git
	acct-user/patronus
	acct-group/patronus
	ha? ( acct-user/patronus-ha acct-group/patronus-ha )
	sec-keys/openpgp-keys-errantsolutions
	sys-auth/pambase
	sys-libs/pam
	sys-apps/iproute2
	sys-apps/ethtool
	net-firewall/nftables
"
# dev-vcs/git: the overlay (repos.conf, written by `patronus update configure`) is a git repository: without git `emerge --sync` cannot reach it.
# src_install chowns to patronus:patronus, so the account must exist while it runs (the real ebuild does the same)
DEPEND="${RDEPEND}"

# Where the application stage left the files (overridable for a test build).
PATRONUS_IMAGE_PAYLOAD="${PATRONUS_IMAGE_PAYLOAD:-/usr/share/patronus-image/payload}"

S="${WORKDIR}/payload"

src_unpack() {
	mkdir -p "${S}" || die
	if [[ -n ${PATRONUS_PAYLOAD_PUBLISHED} ]]; then
		local f="patronus-payload-${PV}-$(usex amd64 x86_64 aarch64).tar.zst"
		tar -xaf "${DISTDIR}/${f}" -C "${S}" || die "cannot unpack ${f}"
	else
		[[ -d ${PATRONUS_IMAGE_PAYLOAD}/files && -x ${PATRONUS_IMAGE_PAYLOAD}/bin/patronus-cli ]] \
			|| die "no Patronus payload in ${PATRONUS_IMAGE_PAYLOAD}: this ebuild only installs what the live-ISO build staged (bin/ and files/)"
		cp -a "${PATRONUS_IMAGE_PAYLOAD}/." "${S}/" || die
	fi
	[[ -d ${S}/files && -x ${S}/bin/patronus-cli ]] || die "the Patronus payload has no bin/ and files/"
}

src_install() {
	local f n

	dobin bin/patronus-cli bin/patronus-web bin/patronus-install
	dobin files/patronus-ha-leases
	dosym patronus-cli /usr/bin/patronus
	insinto /usr/share/bash-completion/completions
	newins files/patronus.bash-completion patronus
	insinto /usr/share/fish/vendor_completions.d
	newins files/patronus.fish-completion patronus.fish

	# the release file: version, channel, commit and build time of THIS payload (written by the application stage; a
	# payload without one says unknown). Real file under /usr/lib, linked from /etc (CONFIG_PROTECT never freezes it).
	{
		echo "PATRONUS_TIER=standard"
		if [[ -s buildinfo ]]; then cat buildinfo; else
			printf 'PATRONUS_VERSION=%s\nPATRONUS_CHANNEL=unknown\nPATRONUS_COMMIT=unknown\nPATRONUS_BUILD_EPOCH=unknown\nPATRONUS_BUILD_TIME="unknown"\n' "${PV%%_p*}"
		fi
		echo "PATRONUS_PACKAGE=${PF}"
	} > "${T}/patronus-release" || die
	insinto /usr/lib
	doins "${T}/patronus-release"
	dosym ../usr/lib/patronus-release /etc/patronus-release

	# Horcrux guest agent (x86_64 images; staged by the application stage): the host asks it about hibernate readiness and runs
	# it through the QEMU agent channel, so the binary is what matters; the service (both inits) serves Horcrux Console.
	# The package never enables it: patronus-qga-enable does, inside a Horcrux/QEMU guest only.
	if [[ -x guest-agent/horcrux-guest-agent ]]; then
		dobin guest-agent/horcrux-guest-agent
		newinitd guest-agent/horcrux-guest-agent.initd horcrux-guest-agent
		systemd_dounit guest-agent/horcrux-guest-agent.service
		insinto /etc/horcrux
		newins guest-agent/guest-tools.conf guest-tools.conf
	fi

	for f in files/*.service files/*.timer; do
		[[ -e ${f} ]] || continue
		case ${f##*/} in patronus-dashboard.*) continue ;; esac
		systemd_dounit "${f}"
	done
	# unbound keeps /var/lib/unbound (root:unbound 0775): the vendor unit would chown it to root and DNSSEC autotrust fails
	systemd_install_dropin unbound.service files/unbound-patronus.conf

	for f in files/*.initd; do
		n=${f##*/}; n=${n%.initd}
		case ${n} in patronus-dashboard) continue ;; esac
		newinitd "${f}" "${n}"
	done
	newconfd files/patronus.confd patronus
	# monthly DB-IP country/ASN refresh behind the traffic insight page (the systemd twin is the .timer above)
	exeinto /etc/cron.monthly
	newexe files/patronus-ipdb.cron patronus-ipdb
	# hourly trigger of the automatic update on OpenRC (the program decides; policy None = nothing happens)
	exeinto /etc/cron.hourly
	newexe files/patronus-autoupdate.cron patronus-autoupdate
	keepdir /var/lib/patronus/autoupdate

	insinto /etc/patronus
	doins files/patronus.toml files/web-auth.toml
	# the same defaults, outside CONFIG_PROTECT: the base/theirs of the configuration merge on the next update (config_merge)
	insinto /usr/share/patronus/defaults
	doins files/patronus.toml files/web-auth.toml
	# web login = system users: the "patronus" PAM service mirrors the system login
	pamd_mimic_system patronus auth account

	# kernel install/removal rewrites grub.cfg on installs without boot environments (mirrors net-firewall/patronus)
	exeinto /etc/kernel/postinst.d
	newexe files/patronus-boot-entry 91-patronus-boot-entry
	exeinto /etc/kernel/postrm.d
	newexe files/patronus-boot-entry 91-patronus-boot-entry
	exeinto /etc/grub.d
	newexe files/patronus-grub-unattended 11_patronus_unattended
	insinto /etc/conf.d
	newins files/patronus-boot-entry.confd patronus-boot-entry

	keepdir /var/lib/patronus /var/log/patronus /var/lib/patronus/feeds \
		/etc/patronus/rules.d /etc/patronus/openvpn /etc/patronus/ipsec /etc/patronus/unbound \
		/etc/patronus/certificates /etc/patronus/tls

	fowners patronus:patronus /var/lib/patronus /var/log/patronus /var/lib/patronus/feeds \
		/etc/patronus/openvpn /etc/patronus/ipsec /etc/patronus/unbound /etc/patronus/certificates /etc/patronus/tls
	# group patronus so the unprivileged web service can read the config and reach its TLS directory
	fowners root:patronus /etc/patronus /etc/patronus/patronus.toml /etc/patronus/web-auth.toml
	fperms 0750 /etc/patronus /etc/patronus/openvpn /etc/patronus/ipsec
	fperms 0640 /etc/patronus/patronus.toml /etc/patronus/web-auth.toml
	# the HA identity and gate services have their own account (least privilege): their files live apart from the web UI's
	if use ha; then
		keepdir /etc/patronus-ha /var/lib/patronus-ha
		fowners root:patronus-ha /etc/patronus-ha
		fperms 0750 /etc/patronus-ha
		fowners patronus-ha:patronus-ha /var/lib/patronus-ha
		fperms 0750 /var/lib/patronus-ha
	fi
	fperms 0700 /etc/patronus/certificates /etc/patronus/tls
}

# A RUNNING old failover pair (v1: HA on, the fence site file, HA v2 never switched on) is not converted by any version: the v1 fence
# controller is gone from this package and an old and a new router cannot be a pair (both ended without an owner of the WAN, measured on
# a lab pair, 2026-12-30). The supported way is three steps: switch failover off on the old version, update both routers, pair them again.
# Refused here, before anything is merged, with those steps. PATRONUS_ALLOW_V1_UPDATE=1 overrides it. A single router, a router whose
# failover is off, a pair that is already on v2 and a first install are never stopped. Marker: ha-v1-update-stop.
pkg_pretend() {
	[[ -n ${REPLACING_VERSIONS} ]] || return 0
	[[ -z ${ROOT} || ${ROOT} == / ]] || return 0
	[[ -z ${PATRONUS_ALLOW_V1_UPDATE} ]] || return 0
	local db=${PATRONUS_DB:-${EPREFIX}/var/lib/patronus/config.db}
	[[ -f ${EPREFIX}/etc/patronus/ha-fence.site && -f ${db} ]] || return 0
	type -P sqlite3 >/dev/null || return 0 # lint-store-open: allow the package step only tests for the program
	local en v2
	en=$(sqlite3 -readonly -cmd '.timeout 5000' "${db}" "select value from lan_settings where key='ha.enabled'" 2>/dev/null) # lint-store-open: allow read-only with a busy timeout
	v2=$(sqlite3 -readonly -cmd '.timeout 5000' "${db}" "select value from lan_settings where key='ha.v2'" 2>/dev/null) # lint-store-open: allow read-only with a busy timeout
	case ${en} in 1|true|yes|on) ;; *) return 0 ;; esac
	case ${v2} in 1|true|yes|on) return 0 ;; esac
	eerror "This member runs a high-availability pair on the old failover (v1, /etc/patronus/ha-fence.site)."
	eerror "A running old pair is not converted: an old and a new router cannot work as a pair. Nothing was changed. The supported way:"
	eerror "  1. Switch failover off on BOTH routers while they still run the old version (HA page, or: patronus ha-sync configure)."
	eerror "  2. Update both routers: the one without the internet line first, then the one that has it (this command, one after the other)."
	eerror "  3. Pair the two routers again on the new version (HA page), starting with the router that had the line."
	eerror "What to expect: switching failover off on the router that has the line ends the internet line for the whole LAN (the old version gives it up,"
	eerror "the other router does not take it); it is back about a minute after step 3. To keep this short, do the router without the line completely"
	eerror "first (steps 1 and 2), then the other one: in the lab that was about 3.5 minutes without internet, 7 minutes when both are switched off first."
	eerror "Details: docs/HA-MAINTENANCE.md. To update this member anyway: PATRONUS_ALLOW_V1_UPDATE=1 emerge ... (not for a running pair)."
	die "refusing to update over an active v1 HA pair"
}

pkg_preinst() {
	# Configuration merge base (docs/UPDATING.md "Configuration files"): the defaults of the version about to be replaced are what the
	# NEW defaults are merged against. Shell, not the old binary: it predates `config merge`. No copy = a system from before this
	# mechanism: the new binary knows the defaults those shipped.
	if [[ -z ${ROOT} || ${ROOT} == / ]]; then
		local _f
		for _f in patronus.toml web-auth.toml; do
			if [[ -f ${EROOT}/usr/share/patronus/defaults/${_f} && ! -f ${EROOT}/var/lib/patronus/config-base/${_f} ]]; then
				mkdir -p "${EROOT}/var/lib/patronus/config-base" \
					&& cp -p "${EROOT}/usr/share/patronus/defaults/${_f}" "${EROOT}/var/lib/patronus/config-base/${_f}" || true
			fi
		done
	fi
}

# Rollback path of an upgrade: keep a binary package of the version that is about to be replaced (the image-built one has none), so
#   emerge --usepkgonly --oneshot =net-firewall/patronus-<previous>      puts it back (dispatch-conf keeps the previous config revisions)
# Best effort: a failure here never blocks the update.
# Runs in pkg_setup, NOT pkg_preinst: preinst runs inside the merge while emerge holds the vdb lock (/var/db/.pkg.portage_lockfile) and
# quickpkg needs the same lock, so it deadlocked forever (rustinion-daemon @world update hung 67 min, 2026-12-18). Setup holds no lock.
pkg_setup() {
	[[ -n ${REPLACING_VERSIONS} ]] || return 0
	[[ -z ${ROOT} || ${ROOT} == / ]] || return 0
	type -P quickpkg >/dev/null || return 0
	local v pkgdir out
	pkgdir=${PKGDIR:-/var/cache/binpkgs}   # portageq dies in ebuild scope; Portage exports PKGDIR
	for v in ${REPLACING_VERSIONS}; do
		compgen -G "${pkgdir}/${CATEGORY}/${PN}/${PN}-${v}*" >/dev/null && continue
		# A binary merge runs this phase with the saved environment of the BUILD host's package, which carries its binpkg signing
		# settings (BINPKG_GPG_SIGNING_*): quickpkg then tries to sign with a key no router has and dies with "GnuPG unlock failed",
		# so no rollback package was ever kept on a binhost update (CI run 60274). Run it without the exported signing variables
		# (a signing setup the administrator put in make.conf still applies), and say WHY when it fails.
		# rollback-package-kept: marker read by ci/upgrade-path/update-guest.sh
		out=$(timeout 300 env -u BINPKG_GPG_SIGNING_KEY -u BINPKG_GPG_SIGNING_GPG_HOME -u BINPKG_GPG_SIGNING_BASE_COMMAND \
			-u BINPKG_GPG_SIGNING_DIGEST quickpkg --include-config=y "=${CATEGORY}/${PN}-${v}" 2>&1) \
			&& compgen -G "${pkgdir}/${CATEGORY}/${PN}/${PN}-${v}*" >/dev/null \
			|| ewarn "could not keep a rollback binary package of ${PN}-${v}: $(printf '%s' "${out}" | tail -n 2 | tr '\n' ' ')"
	done
}

# After an upgrade of a running system: restart what runs the replaced binaries (the web service and the apply daemon; the nftables rules
# live in the kernel and the dataplane services are not restarted: they pick the new binary at their next start/apply, so an update never
# drops the firewall or leases). Nothing is touched in an image build, a chroot or when the service is not running. Both inits.
# Also (re)writes Portage's own configuration for the update channel (repos.conf for the overlay etc.): every installed system, whichever
# image it came from, then syncs/updates with plain `emerge`.
pkg_postinst() {
	# net-dns/unbound installs /etc/unbound/var as root:unbound 0770 for the anchor file of auto-trust-anchor-file; Patronus keeps its anchor in
	# /var/lib/unbound/root.key (the directory unbound writes), so this one is empty and nothing writes there. root:unbound 0750: the service can still
	# read it, group write is gone (image gate normalize-fs-perms; health check "BAD directory mode: /etc/unbound/var is 770"). Not touched when it holds
	# files other than Portage's .keep marker (an administrator keeps the anchor there on purpose); an update of net-dns/unbound puts 0770 back and the next update of this package undoes it.
	if [[ -d ${EROOT}/etc/unbound/var && -z $(find "${EROOT}/etc/unbound/var" -mindepth 1 ! -name '.keep*' 2>/dev/null) ]]; then
		chown root:unbound "${EROOT}/etc/unbound/var" 2>/dev/null && chmod 0750 "${EROOT}/etc/unbound/var" \
			|| ewarn "could not tighten ${EROOT}/etc/unbound/var to root:unbound 0750"
	fi
	# Merge the new shipped defaults into the live files (new keys added, the administrator's values kept, keys the new version no longer
	# reads commented out; timestamped backup, validated, atomic; resolves the ._cfg files Portage left). Never replaces the file in use,
	# never fails the merge of the package: a rejected merge leaves the file as it was and says so (patronus-cli config merge --dry-run).
	# Before the service restart below, so the web service reads the merged file. An image build (ROOT set) only records the base.
	if [[ -z ${ROOT} || ${ROOT} == / ]]; then
		if [[ -x ${EPREFIX}/usr/bin/patronus-cli ]]; then
			"${EPREFIX}"/usr/bin/patronus-cli config merge --quiet --version "${PVR}" \
				|| ewarn "the configuration merge left a file unchanged: run 'patronus-cli config merge --dry-run' (docs/UPDATING.md)"
		fi
	else
		local _g
		for _g in patronus.toml web-auth.toml; do
			[[ -f ${EROOT}/usr/share/patronus/defaults/${_g} && ! -f ${EROOT}/var/lib/patronus/config-base/${_g} ]] \
				&& mkdir -p "${EROOT}/var/lib/patronus/config-base" \
				&& cp -p "${EROOT}/usr/share/patronus/defaults/${_g}" "${EROOT}/var/lib/patronus/config-base/${_g}"
		done
	fi
	# A router whose old failover (v1) was switched off before this update still has the old controller's leftovers: its processes (they outlive
	# the replace: the init script is gone), its WAN guard tables, the site file, the old virtual IPs and settings. Nothing converts them: they are
	# retired, so that nothing of the old pair acts and the HA page starts clean; the pair is made again on this version (docs/HA-MAINTENANCE.md).
	# A router that never ran the old failover has no site file and is not touched; one whose failover is still on refuses (the stop in pkg_pretend).
	if [[ -n ${REPLACING_VERSIONS} && ( -z ${ROOT} || ${ROOT} == / ) && -e ${EPREFIX}/etc/patronus/ha-fence.site && -x ${EPREFIX}/usr/bin/patronus-cli ]]; then
		"${EPREFIX}"/usr/bin/patronus-cli ha-sync retire-v1 \
			|| ewarn "the old failover's leftovers were not retired: run 'patronus-cli ha-sync retire-v1' after switching failover off (docs/HA-MAINTENANCE.md)"
	fi
	if [[ -z ${ROOT} || ${ROOT} == / ]]; then
		if [[ -x ${EPREFIX}/usr/bin/patronus-cli ]]; then
			"${EPREFIX}"/usr/bin/patronus-cli update configure \
				|| ewarn "could not write Portage's update-channel configuration: run 'patronus update configure' as root"
		fi
		local svc
		for svc in patronus-web patronus-applyd; do
			if [[ -d /run/systemd/system ]]; then
				systemctl try-restart "${svc}.service" >/dev/null 2>&1 || true
			elif [[ -x ${EPREFIX}/etc/init.d/${svc} ]]; then
				"${EPREFIX}/etc/init.d/${svc}" --ifstarted restart >/dev/null 2>&1 || true
			fi
		done
	fi
	elog "Patronus ${PVR} installed. Update later with the normal Gentoo workflow:"
	elog "  emerge --sync && emerge -avuUND --with-bdeps=y @world     (docs/UPDATING.md)"
	elog "Changed defaults of /etc/patronus/*.toml are merged into your files automatically (patronus-cli config merge --status); there is nothing to etc-update there."
}
