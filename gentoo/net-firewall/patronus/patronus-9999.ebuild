# Copyright 2025 Gentoo Authors
# Distributed under the terms of the GNU General Public License v3

EAPI=8

CRATES=""

inherit cargo git-r3 pam systemd

DESCRIPTION="Modern firewall and network security platform built with Rust"
HOMEPAGE="https://git.canutethegreat.com/CanuteTheGreat/patronus"

EGIT_REPO_URI="https://git.canutethegreat.com/CanuteTheGreat/patronus.git"

if [[ ${PV} != 9999 ]]; then
	EGIT_COMMIT="v${PV}"
	KEYWORDS="~amd64 ~arm64 ~riscv"
fi
# Live (9999) ebuilds are intentionally left unkeyworded per Gentoo devmanual.

LICENSE="GPL-3+"
SLOT="0"

# USE flags matching Patronus feature set (The Gentoo Way - OPTIONS!)
IUSE="
	+web +cli +api
	dashboard
	+nftables iptables
	+dhcp +dns +unbound bind dnsmasq kea +ntp gps
	+vpn +wireguard openvpn ipsec
	+multiwan
	ha
	+monitoring prometheus netflow collectd
	+captive-portal
	intrusion-detection suricata snort
	syslog igmp mdns udp-relay kea-ddns nat64 l2tp upnp vrf web-proxy reverse-proxy dynamic-routing sdwan
	+vlan qos +tc
	certificates acme certbot
	ldap radius +totp +plugins
	+segmentation wifi-ap +wifi-client +guest +ui-v2
	+uci-import
	geoip geoip2
	+aliases +insight
	scheduled-rules
	+pppoe +dhcpcd
	wireless hostapd iwd
	squid tinyproxy
	+backup
	gitops
	+license-bundle
	+systemd +openrc
	test
"

REQUIRED_USE="
	ha? ( cli nftables )
	|| ( nftables iptables )
	|| ( systemd openrc )
	dns? ( || ( unbound bind dnsmasq ) )
	gps? ( ntp )
	vpn? ( || ( wireguard openvpn ipsec ) )
	intrusion-detection? ( || ( suricata snort ) )
	certificates? ( || ( acme certbot ) )
	wireless? ( || ( hostapd iwd ) )
	wifi-ap? ( segmentation )
	kea-ddns? ( dhcp )
	squid? ( !tinyproxy )
	tinyproxy? ( !squid )
	geoip2? ( !geoip )
	bind? ( !unbound !dnsmasq )
	unbound? ( !bind )
	dnsmasq? ( !bind )
"

# DNS filtering catalog (USE=dns, docs/DNS-FILTERING.md): Unbound's rpz: module (rpz-log, rpz-action-override)
# needs >= 1.13; the lists are downloaded with curl; the allow list's regular expressions are a crate
# (regex-lite), nothing to install.
# DHCP server (USE=dhcp): Kea (USE=kea; RA via radvd) or dnsmasq (DHCPv4/v6,
# RA and relay in one daemon). Relays always use dnsmasq. Patronus writes the
# config these packages' own init scripts read (/etc/kea, /etc/dnsmasq.conf,
# /etc/radvd.conf) and drives them through OpenRC or systemd. USE=ntp: chrony.
# USE=web: curl (event webhooks, DDNS), conntrack-tools, the Monitoring page's "top connections" reader on
# kernels without CONFIG_NF_CONNTRACK_PROCFS (no /proc/net/nf_conntrack).
# (No comments inside RDEPEND: Portage would parse '#' as an atom.)
RDEPEND="
	net-firewall/patronus-motd
	acct-user/patronus
	sys-auth/pambase
	sys-libs/pam
	acct-group/patronus
	ha? ( acct-user/patronus-ha acct-group/patronus-ha )
	gitops? ( dev-libs/openssl:0= sys-libs/zlib:= )
	nftables? ( net-firewall/nftables )
	iptables? ( net-firewall/iptables )
	dhcp? (
		kea? ( net-misc/kea net-misc/radvd net-dns/dnsmasq )
		!kea? ( net-dns/dnsmasq )
	)
	ntp? ( net-misc/chrony )
	kea-ddns? ( net-misc/kea )
	gps? ( sci-geosciences/gpsd )
	dns? (
		unbound? ( >=net-dns/unbound-1.13 net-misc/curl )
		bind? ( net-dns/bind )
		dnsmasq? ( net-dns/dnsmasq net-misc/curl )
	)
	vpn? (
		wireguard? ( net-vpn/wireguard-tools )
		openvpn? ( net-vpn/openvpn )
		ipsec? ( net-vpn/strongswan dev-libs/openssl )
	)
	|| ( net-misc/iputils sys-apps/busybox )
	multiwan? ( sys-apps/iproute2 )
	ha? ( net-misc/iputils net-misc/openssh sys-process/procps sys-cluster/keepalived net-firewall/conntrack-tools )
	syslog? ( app-admin/rsyslog )
	igmp? ( net-misc/igmpproxy )
	mdns? ( net-dns/avahi )
	net-analyzer/tcpdump
	net-analyzer/traceroute
	nat64? ( net-proxy/tayga )
	l2tp? ( net-dialup/xl2tpd net-dialup/ppp )
	upnp? ( net-misc/miniupnpd[nftables] )
	web-proxy? ( net-proxy/squid )
	reverse-proxy? ( net-proxy/haproxy )
	dynamic-routing? ( net-misc/frr )
	netflow? ( net-analyzer/softflowd )
	sdwan? ( net-vpn/wireguard-tools dev-libs/openssl:0= || ( net-misc/iputils sys-apps/busybox ) )
	monitoring? (
		prometheus? ( app-metrics/prometheus )
		netflow? ( net-analyzer/softflowd )
		collectd? ( app-metrics/collectd )
	)
	intrusion-detection? (
		suricata? ( net-analyzer/suricata )
		snort? ( net-analyzer/snort )
	)
	vlan? ( sys-apps/iproute2 )
	segmentation? ( sys-apps/iproute2 net-firewall/nftables )
	guest? ( net-dns/dnsmasq sys-apps/iproute2 net-firewall/nftables hostapd? ( net-wireless/hostapd ) )
	wifi-ap? ( net-wireless/hostapd net-wireless/iw )
	wifi-client? ( net-wireless/wpa_supplicant net-wireless/iw )
	qos? ( sys-apps/iproute2 )
	tc? ( sys-apps/iproute2 )
	certificates? (
		acme? ( app-crypt/acme-sh )
		certbot? ( app-crypt/certbot )
	)
	ldap? ( dev-libs/openssl:0= )
	radius? ( net-dialup/freeradius )
	geoip? ( dev-libs/geoip )
	geoip2? ( dev-libs/libmaxminddb )
	pppoe? ( net-dialup/ppp )
	dhcpcd? ( net-misc/dhcpcd )
	!dhcpcd? ( sys-apps/busybox )
	sys-apps/iproute2
	sys-apps/ethtool
	web? ( net-firewall/conntrack-tools net-misc/curl )
	insight? (
		net-misc/curl
		openrc? ( virtual/cron )
	)
	squid? ( net-proxy/squid )
	tinyproxy? ( net-proxy/tinyproxy )
	wireless? (
		hostapd? ( net-wireless/hostapd )
		iwd? ( net-wireless/iwd )
	)
	systemd? ( sys-apps/systemd )
	openrc? ( sys-apps/openrc )
"

DEPEND="${RDEPEND}"
# dev-libs/protobuf: raft-proto's build script (via the protobuf-build crate)
# shells out to `protoc` to generate Rust bindings from .proto files at
# compile time; it isn't vendored or built from source, Cargo just expects
# it on PATH. Without it the build script panics with a bare
# `Option::unwrap() on a None value` in protobuf-build's own protoc-lookup
# code -- confirmed live in run #142's compile phase -- rather than a clear
# "protoc not found" message, because protobuf-build unwraps the lookup
# result instead of erroring on it.
BDEPEND="
	|| ( >=dev-lang/rust-1.75 >=dev-lang/rust-bin-1.75 )
	dev-libs/protobuf
	license-bundle? ( dev-lang/python )
"

QA_FLAGS_IGNORED="usr/bin/patronus.*"

# NOTE: both the cargo and git-r3 eclasses export src_unpack; since git-r3 is
# inherited after cargo, its src_unpack wrapper silently replaces cargo's,
# so cargo_gen_config() never runs and any later cargo_env/cargo_src_compile
# call dies with: "FATAL: please call cargo_gen_config before using cargo_env"
# Define src_unpack explicitly to run both (live ebuild: use cargo_live_src_unpack).
#
# cargo_live_src_unpack stopped doing `cd "${S}"` itself (::gentoo 2026-11-04,
# "cargo.eclass: cargo_live_src_unpack don't cd to ${S}"), so its `cargo fetch`
# ran in ${WORKDIR} and died with "could not find Cargo.toml" on any image whose
# Portage snapshot is newer than that (CI base image rebuilt 2026-11-14).
# Run it from ${S}; harmless with the older eclass that cd'd there itself.
src_unpack() {
	git-r3_src_unpack
	pushd "${S}" >/dev/null || die
	cargo_live_src_unpack
	popd >/dev/null || die
}

src_configure() {
	# NOTE: IUSE still exposes 'tc' and 'aliases' (they gate real
	# RDEPEND entries, e.g. tc? ( sys-apps/iproute2 )), but neither maps to
	# an actual cargo feature anywhere in this workspace (grepped every
	# crate's Cargo.toml -- no 'tc' or 'aliases' feature is defined by any
	# member). Forwarding them via usex here made cargo fail hard with
	# "none of the selected packages contains these features", which is
	# what was actually killing 'Gentoo Docker Build' in CI (not the
	# earlier from-source-rust-bootstrap issue, which was already fixed) --
	# do not re-add without first adding the matching cargo feature.
	# NOTE (2026-10-01, CI job 10563/run 130): the previous version of this
	# list forwarded USE-flag names directly as cargo feature names (e.g.
	# "dhcp", "dns", "wireguard", "multiwan"), but patronus-cli/Cargo.toml
	# does not define features by those names -- it defines dhcp-server,
	# dns-server, vpn-wireguard, vpn-openvpn, vpn-ipsec (multiwan was
	# missing a crate feature entirely until this commit added one that
	# forwards to patronus-network/multiwan). Every mismatched name here
	# made cargo die with "the package 'patronus-cli' does not contain
	# these features", which is what was actually killing the Gentoo
	# Docker Build job (not the earlier --path-forwarding issue above,
	# which was already fixed). Flags with no backing cargo feature at
	# all (monitoring/prometheus/netflow/captive-portal/
	# suricata/qos/certificates/acme/ldap/radius/geoip/
	# scheduled-rules/wireless) are intentionally left out of this
	# list -- see the matching IUSE comment for the ones that still gate
	# real RDEPEND entries only, and do not re-add any of these to
	# myfeatures without first adding the matching cargo feature.
	local myfeatures=(
		$(usex web "web" "")
		$(usex cli "cli" "")
		$(usex api "api" "")
		$(usex dhcp "dhcp-server" "")
		$(usex dns "dns-server" "")
		$(usex unbound "dns-server" "")
		$(usex dnsmasq "dns-server" "")
		$(usex ntp "ntp-server" "")
		$(usex wireguard "vpn-wireguard" "")
		$(usex openvpn "vpn-openvpn" "")
		$(usex ipsec "vpn-ipsec" "")
		$(usex multiwan "multiwan" "")
		$(usex monitoring "monitoring" "")
		$(usex prometheus "monitoring-prometheus" "")
		$(usex captive-portal "captive-portal" "")
		$(usex vlan "vlan" "")
		$(usex pppoe "pppoe" "")
		$(usex dhcpcd "dhcpcd" "")
		$(usex qos "qos" "")
		$(usex backup "backup" "")
		$(usex totp "totp" "")
		$(usex gitops "gitops" "")
		$(usex ha "ha" "")
		$(usex syslog "syslog" "")
		$(usex netflow "netflow" "")
		$(usex igmp "igmp" "")
		$(usex udp-relay "udp-relay" "")
		$(usex kea-ddns "kea-ddns" "")
		$(usex mdns "mdns" "")
		$(usex nat64 "nat64" "")
		$(usex l2tp "l2tp" "")
		$(usex upnp "upnp" "")
		$(usex vrf "vrf" "")
		$(usex web-proxy "web-proxy" "")
		$(usex reverse-proxy "reverse-proxy" "")
		$(usex intrusion-detection "intrusion-detection" "")
		$(usex dynamic-routing "dynamic-routing" "")
		$(usex sdwan "sdwan-edge" "")
		$(usex ldap "ldap" "")
		$(usex plugins "plugins" "")
		$(usex segmentation "segmentation" "")
		$(usex wifi-ap "wifi-ap" "")
		$(usex ui-v2 "ui-v2" "")
		$(usex guest "guest" "")
		$(usex wifi-client "wifi-client" "")
		$(usex uci-import "uci-import" "")
		certs
	)

	cargo_src_configure --no-default-features
}

src_compile() {
	# aws-lc-sys's build.rs hard-codes "-O0" for one translation unit
	# (third_party/jitterentropy/.../jitterentropy-base.c) -- that file
	# has a literal #error guard that fires if it's compiled with any
	# optimization at all ("The CPU Jitter random number generator must
	# not be compiled with optimizations"). The `cc` crate (cc-rs) that
	# aws-lc-sys's build script uses appends the profile's CFLAGS/CXXFLAGS
	# (which Portage exports as plain env vars for every build, including
	# cargo build-script subprocesses) AFTER its own per-file flags, so
	# gcc sees "... -O0 ... -O2 -pipe" on the command line and -- since
	# gcc uses whichever -O flag appears LAST -- picks -O2, the #error
	# guard fires, and `cargo build` hard-fails for the whole workspace.
	# Confirmed live in run #146/job 11545 (Gentoo Docker Build).
	#
	# Fix: strip any optimization-level flag out of CFLAGS/CXXFLAGS before
	# invoking cargo, so cc-rs's own per-translation-unit choice (including
	# the required -O0 for jitterentropy) is never re-overridden. This only
	# affects the C code cargo build-scripts compile as part of this one
	# crate's build (aws-lc-sys and friends) -- it does not change how any
	# other ebuild's C sources get built, and Rust-side optimization is
	# controlled separately below via CARGO_PROFILE_RELEASE_OPT_LEVEL.
	export CFLAGS="$(printf '%s' "${CFLAGS}" | sed -E 's/-O[0-9s]?//g')"
	export CXXFLAGS="$(printf '%s' "${CXXFLAGS}" | sed -E 's/-O[0-9s]?//g')"

	export CARGO_PROFILE_RELEASE_OPT_LEVEL=3
	export CARGO_PROFILE_RELEASE_LTO=true
	export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1

	# CPU target. Never default to target-cpu=native: the Gentoo Docker
	# Build job publishes the resulting image/binpkg, and a native build on
	# an Intel runner (AVX512-FP16) dies with SIGILL (exit 132) on AMD hosts.
	# Default to a portable baseline; set PATRONUS_TARGET_CPU=native (or any
	# rustc target-cpu) in make.conf/env for a host-tuned local build.
	if use amd64; then
		export RUSTFLAGS="${RUSTFLAGS} -C target-cpu=${PATRONUS_TARGET_CPU:-x86-64-v2}"
	elif use arm64; then
		export RUSTFLAGS="${RUSTFLAGS} -C target-cpu=${PATRONUS_TARGET_CPU:-generic}"
	elif use riscv; then
		export RUSTFLAGS="${RUSTFLAGS} -C target-cpu=generic-rv64"
	fi

	# what this build is, for `patronus --version`, the web UI, the API and the release file. Commit = the checkout git-r3 made,
	# time = that commit's own time (never the clock: the same commit builds the same binary). Anything we cannot read stays unknown (crates/patronus-core/build.rs).
	export PATRONUS_BUILD_COMMIT="${EGIT_VERSION}"
	# a tagged release builds as `release`, the live ebuild (main) as `daily`
	export PATRONUS_BUILD_CHANNEL=$([[ ${PV} == 9999 ]] && echo daily || echo release)
	local gd
	for gd in "${EGIT3_STORE_DIR:-${PORTAGE_ACTUAL_DISTDIR:-${DISTDIR}}/git3-src}"/*; do
		[[ -d ${gd} && -n ${EGIT_VERSION} ]] || continue
		git --git-dir="${gd}" cat-file -e "${EGIT_VERSION}^{commit}" 2>/dev/null || continue
		PATRONUS_BUILD_EPOCH=$(git --git-dir="${gd}" show -s --format=%ct "${EGIT_VERSION}") && export PATRONUS_BUILD_EPOCH
		break
	done

	# No cargo_src_compile here (measured in runs 73610/74576/74125, 2027-01-01): src_install builds and installs every
	# binary itself with `cargo install --path ...` (own feature set per crate, own temp target dir), so the whole-workspace
	# `cargo build --release` that used to run here (all 46 members, a fat-LTO link per binary, 1049 units) produced
	# target/release files that nothing installs or reads. Same flags for the installed binaries: the exports above still
	# reach src_install (Portage keeps the exported environment between phases).
	einfo "src_compile: nothing to build here, src_install builds each installed binary once (cargo install)"
}

# The three installed binaries (patronus-cli, patronus-web, patronus-dashboard) are built by three independent `cargo install`
# runs, each ending in one single-threaded fat-LTO rustc (measured run 75236: 10.4, 9.0 and 3.8 min of 13.6, 10.6 and 6.8 min,
# one after the other = 31 min). They share nothing, so they can run side by side: each one into its own --root, then the
# binary is installed with dobin. Same command line, same flags, same features per crate, so the same binaries
# (.forgejo/workflows/package-ab.yml compares every installed file). Side by side needs memory for three LTO links: when
# the build host has less than PATRONUS_PARALLEL_MIN_KB (default 12 GB) available, or PATRONUS_SERIAL_INSTALL is set, the
# installs run one after the other exactly as before.
_patronus_parallel_install() {
	[[ -n ${PATRONUS_SERIAL_INSTALL} ]] && return 1
	local avail_kb
	avail_kb=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo 2>/dev/null)
	einfo "MemAvailable ${avail_kb:-unknown} kB, side by side needs ${PATRONUS_PARALLEL_MIN_KB:-12000000} kB"
	[[ ${avail_kb:-0} -ge ${PATRONUS_PARALLEL_MIN_KB:-12000000} ]]
}

# _patronus_cargo_bg NAME CMD...: run CMD (a cargo install into its own root) in the background, every output line prefixed [NAME]
_patronus_cargo_bg() {
	local name=${1} ; shift
	einfo "[${name}] ${*}"
	{ cargo_env "${@}"; } > >(sed -u "s/^/[${name}] /") 2>&1 &
	_PATRONUS_BG_PIDS[${name}]=$!
}

# _patronus_cargo_wait NAME: wait for that install, die when it failed, then install its binary
_patronus_cargo_wait() {
	local name=${1}
	wait "${_PATRONUS_BG_PIDS[${name}]}" || die "cargo install (${name}) failed"
	dobin "${T}/root-${name}/bin/${name}"
}

src_install() {
	local parallel= ; declare -A _PATRONUS_BG_PIDS
	_patronus_parallel_install && parallel=yes
	einfo "binaries: $([[ ${parallel} ]] && echo 'three cargo installs side by side' || echo 'cargo installs one after the other')"
	# the release file (every tier has /etc/patronus-release): what this install is. Commit and time come from the git
	# checkout (src_compile), so a rebuild of the same commit is identical.
	{
		echo "PATRONUS_TIER=standard"
		echo "PATRONUS_VERSION=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' "${S}/Cargo.toml" | head -n1)"
		echo "PATRONUS_CHANNEL=${PATRONUS_BUILD_CHANNEL:-unknown}"
		echo "PATRONUS_COMMIT=${PATRONUS_BUILD_COMMIT:-unknown}"
		echo "PATRONUS_BUILD_EPOCH=${PATRONUS_BUILD_EPOCH:-unknown}"
		if [[ ${PATRONUS_BUILD_EPOCH} =~ ^[0-9]+$ ]]; then
			echo "PATRONUS_BUILD_TIME=\"$(TZ=America/Los_Angeles date -d "@${PATRONUS_BUILD_EPOCH}" '+%Y-%m-%d %H:%M %Z')\""
		else
			echo 'PATRONUS_BUILD_TIME="unknown"'
		fi
		echo "PATRONUS_PACKAGE=${PF}"
	} > "${T}/patronus-release" || die
	insinto /usr/lib
	doins "${T}/patronus-release"
	dosym ../usr/lib/patronus-release /etc/patronus-release
	if use ha; then
		dobin "${FILESDIR}/patronus-ha-leases"
	fi
	# The workspace root Cargo.toml is a virtual manifest (no [package]
	# section) -- cargo_src_install defaults to `cargo install --path ./`,
	# which dies with "found a virtual manifest ... instead of a package
	# manifest" (CI job 10067, run 116). The real installable binary lives
	# in the crates/patronus-cli member crate (the one carrying the web/
	# cli/api/dhcp/dns/wireguard/multiwan/monitoring/... features this
	# ebuild forwards via myfeatures in src_configure) -- point cargo at it
	# explicitly instead of the workspace root.
	#
	# NOTE (2026-09-30, CI job 10120/run 117): a prior fix here set an
	# ad-hoc CARGO_INSTALL_PATH env var before calling cargo_src_install,
	# but cargo.eclass's cargo_src_install() has no such variable -- it
	# only special-cases an explicit "--path" *argument*
	# (`$(has --path ${@} || echo --path ./)`). The env var was silently
	# ignored, cargo_src_install still defaulted to `--path ./` (the
	# workspace root), and the build kept failing with the exact same
	# "found a virtual manifest ... instead of a package manifest" error.
	# Fix: pass `--path ./crates/patronus-cli` directly as an argument to
	# cargo_src_install, which is the real, eclass-documented way to
	# override the install path in a workspace.
	if [[ ${parallel} ]]; then
		# what cargo_src_install runs, with the install root of this one binary
		set -- "${CARGO}" install --path ./crates/patronus-cli --root "${T}/root-patronus-cli" \
			${GIT_CRATES[@]:+--frozen} $(usex debug --debug "") ${ECARGO_ARGS[@]}
		_patronus_cargo_bg patronus-cli "${@}"
	else
		cargo_src_install --path ./crates/patronus-cli
	fi
	# The binary is named patronus-cli, but every init script/unit, the docs
	# and the elog text call it `patronus` -- which was never installed, so
	# patronus-firewall (and the old patronus-web unit) could not start.
	dosym patronus-cli /usr/bin/patronus

	# shell completion (made by `patronus completions`, kept current by a test of patronus-cli)
	insinto /usr/share/bash-completion/completions
	newins "${FILESDIR}/patronus.bash-completion" patronus
	insinto /usr/share/fish/vendor_completions.d
	newins "${FILESDIR}/patronus.fish-completion" patronus.fish

	# patronus-web is a SEPARATE member crate with its own [[bin]] (not a
	# patronus-cli feature) -- the above cargo_src_install call only ever
	# installs patronus-cli, so /usr/bin/patronus-web was never produced at
	# all despite the web USE flag existing and the systemd unit/doc/elog
	# text below all assuming it exists. This is the LIVE (9999) ebuild,
	# the one actually used by the top-level Dockerfile's `docker build`
	# (which sets EGIT_OVERRIDE_REPO_PATRONUS + accepts
	# =net-firewall/patronus-9999 **) -- a prior fix for this exact bug
	# (commit 04a0faa) only touched the pinned patronus-0.1.0.ebuild,
	# leaving the Gentoo Docker Build CI job still failing on
	# `COPY --from=builder /usr/bin/patronus-web` with "not found".
	#
	# NOTE (2026-10-01, CI run 135/job 10731): the naive fix of just calling
	# `cargo_src_install --path ./crates/patronus-web` here still fails,
	# because cargo_src_install() (cargo.eclass) unconditionally appends
	# the readonly ${ECARGO_ARGS[@]} array -- the --features web/cli/api/
	# dhcp-server/... flags set up in src_configure's myfeatures for
	# patronus-cli. patronus-web's own Cargo.toml defines none of those
	# features (`default = []`, no [features] table entries), so cargo
	# dies with "the package 'patronus-web' does not contain these
	# features: api, backup, captive-portal, cli, dhcp-server, ...".
	# There is no cargo CLI flag to negate features already passed on the
	# command line, and ECARGO_ARGS is `readonly` (set once in
	# cargo_src_configure), so we cannot call cargo_src_install() for this
	# crate at all. Replicate its cargo invocation by hand instead,
	# deliberately omitting ${ECARGO_ARGS[@]}, so patronus-web builds with
	# its own (empty) default feature set.
	if use web; then
		# patronus-web's own features (not patronus-cli's): the same USE
		# flags, so the UI only offers what is compiled in -- lane C
		# interfaces (vlan/pppoe/dhcpcd) and the lane D LAN service pages
		# (dhcp, dns/unbound/dnsmasq, ntp).
		local webfeatures=(
			$(usex vlan "vlan" "")
			$(usex pppoe "pppoe" "")
			$(usex dhcpcd "dhcpcd" "")
		)
		# (not `usex`: ci/use-flag-feature-check.sh reads `usex` lines as
		# patronus-cli features, and these are patronus-web's own names)
		use dhcp && webfeatures+=( dhcp )
		use dns && webfeatures+=( dns )
		use ntp && webfeatures+=( ntp )
		use multiwan && webfeatures+=( multiwan )
		# lane F VPN forms (WireGuard / IPsec), lane H TOTP 2FA
		use wireguard && webfeatures+=( wireguard )
		use ipsec && webfeatures+=( ipsec )
		use totp && webfeatures+=( totp )
		use ldap && webfeatures+=( ldap )
		use plugins && webfeatures+=( plugins )
		use segmentation && webfeatures+=( segmentation )
		use wifi-ap && webfeatures+=( wifi-ap )
		use ui-v2 && webfeatures+=( ui-v2 )
		use guest && webfeatures+=( guest )
		use wifi-client && webfeatures+=( wifi-client )
		# the web page's "Import another router" (the same code as `patronus import`)
		use uci-import && webfeatures+=( uci-import )
		use syslog && webfeatures+=( syslog )
		use netflow && webfeatures+=( netflow )
		use igmp && webfeatures+=( igmp )
		use udp-relay && webfeatures+=( udp-relay )
		use kea-ddns && webfeatures+=( kea-ddns )
		use mdns && webfeatures+=( mdns )
		use nat64 && webfeatures+=( nat64 )
		use l2tp && webfeatures+=( l2tp )
		use upnp && webfeatures+=( upnp )
		use vrf && webfeatures+=( vrf )
		use openvpn && webfeatures+=( openvpn )
		use web-proxy && webfeatures+=( web-proxy )
		use reverse-proxy && webfeatures+=( reverse-proxy )
		use intrusion-detection && webfeatures+=( intrusion-detection )
		use dynamic-routing && webfeatures+=( dynamic-routing )
		use sdwan && webfeatures+=( sdwan-edge )
		# TLS backend and the live threat-feed / journald readers are optional web features now (the router tier
		# builds without them); the Gentoo build keeps all three
		webfeatures+=( tls-rustls threat-feeds journal certs )
		local instroot="${ED}/usr"; [[ ${parallel} ]] && instroot="${T}/root-patronus-web"
		set -- "${CARGO}" install --path ./crates/patronus-web \
			--root "${instroot}" \
			${GIT_CRATES[@]:+--frozen} \
			--no-default-features \
			--features "${webfeatures[*]}" \
			$(usex debug --debug "")
		if [[ ${parallel} ]]; then
			_patronus_cargo_bg patronus-web "${@}"
		else
			einfo "${@}"
			cargo_env "${@}" || die "cargo install (patronus-web) failed"
			rm -f "${ED}/usr/.crates.toml" || die
			rm -f "${ED}/usr/.crates2.json" || die
		fi
	fi

	# USE=dashboard: the multi-site SD-WAN enterprise dashboard
	# (crates/patronus-dashboard, used by docker-compose.ha.yml's 3-node HA
	# stack). Like patronus-web it is a feature-less sibling crate, so it must
	# NOT go through cargo_src_install (which would append ECARGO_ARGS'
	# --features list and die with "does not contain these features") --
	# call cargo via cargo_env directly.
	if use dashboard; then
		local instroot="${ED}/usr"; [[ ${parallel} ]] && instroot="${T}/root-patronus-dashboard"
		set -- "${CARGO}" install --path ./crates/patronus-dashboard \
			--root "${instroot}" \
			${GIT_CRATES[@]:+--frozen} \
			$(usex debug --debug "")
		if [[ ${parallel} ]]; then
			_patronus_cargo_bg patronus-dashboard "${@}"
		else
			einfo "${@}"
			cargo_env "${@}" || die "cargo install (patronus-dashboard) failed"
			rm -f "${ED}/usr/.crates.toml" || die
			rm -f "${ED}/usr/.crates2.json" || die
		fi
		keepdir /var/lib/patronus/dashboard
		fowners patronus:patronus /var/lib/patronus/dashboard
		fperms 0750 /var/lib/patronus/dashboard
	fi

	if [[ ${parallel} ]]; then
		# the binaries land in /usr/bin as cargo install put them there (0755, root); nothing else differs
		_patronus_cargo_wait patronus-cli
		use web && _patronus_cargo_wait patronus-web
		use dashboard && _patronus_cargo_wait patronus-dashboard
	fi
	[[ -r /sys/fs/cgroup/memory.peak ]] && einfo "build container memory.peak so far: $(( $(</sys/fs/cgroup/memory.peak) / 1048576 )) MiB"

	# Install init scripts based on USE flags
	if use systemd; then
		systemd_dounit "${FILESDIR}/patronus-web.service"
		systemd_dounit "${FILESDIR}/patronus-firewall.service"
		systemd_dounit "${FILESDIR}/patronus-nic-names.service"
		# root apply broker (lanes C, D) + per-interface DHCP client / pppd
		systemd_dounit "${FILESDIR}/patronus-applyd.service"
		use ha && systemd_dounit "${FILESDIR}/patronus-ha-identity.service"
		use ha && systemd_dounit "${FILESDIR}/patronus-ha-gate.service"
		use ha && systemd_dounit "${FILESDIR}/patronus-ha-link.service"
		# marks the running kernel known-good (patronus-be); without it a new kernel is never a one-shot trial
		systemd_dounit "${FILESDIR}/horcrux-be-good.service"
		# second boot pass: interfaces, routes and daemons once the network is up
		systemd_dounit "${FILESDIR}/patronus-services.service"
		use gitops && systemd_dounit "${FILESDIR}/patronus-gitops.service"
		systemd_dounit "${FILESDIR}/patronus-ztp.service"
		systemd_dounit "${FILESDIR}/patronus-dhcpc@.service"
		systemd_dounit "${FILESDIR}/patronus-daemon@.service"
		use pppoe && systemd_dounit "${FILESDIR}/patronus-pppoe@.service"
		if use wifi-ap; then
			systemd_dounit "${FILESDIR}/patronus-hostapd@.service"
			systemd_dounit "${FILESDIR}/patronus-wifi-events@.service"
			systemd_dounit "${FILESDIR}/patronus-wifi-chan@.service"
		fi
		use wifi-client && systemd_dounit "${FILESDIR}/patronus-wpa@.service"
		use dashboard && systemd_dounit "${FILESDIR}/patronus-dashboard.service"
		# unbound keeps /var/lib/unbound (root:unbound 0775): the vendor unit would chown it to root and DNSSEC autotrust fails
		use unbound && systemd_install_dropin unbound.service "${FILESDIR}/unbound-patronus.conf"
	fi

	if use openrc; then
		newinitd "${FILESDIR}/patronus-web.initd" patronus-web
		newinitd "${FILESDIR}/patronus-firewall.initd" patronus-firewall
		newinitd "${FILESDIR}/patronus-nic-names.initd" patronus-nic-names
		newinitd "${FILESDIR}/patronus-applyd.initd" patronus-applyd
		newinitd "${FILESDIR}/horcrux-be-good.initd" horcrux-be-good
		use ha && newinitd "${FILESDIR}/patronus-ha-identity.initd" patronus-ha-identity
		use ha && newinitd "${FILESDIR}/patronus-ha-gate.initd" patronus-ha-gate
		use ha && newinitd "${FILESDIR}/patronus-ha-link.initd" patronus-ha-link
		newinitd "${FILESDIR}/patronus-services.initd" patronus-services
		use gitops && newinitd "${FILESDIR}/patronus-gitops.initd" patronus-gitops
		newinitd "${FILESDIR}/patronus-ztp.initd" patronus-ztp
		newinitd "${FILESDIR}/patronus-dhcpc.initd" patronus-dhcpc
		newinitd "${FILESDIR}/patronus-daemon.initd" patronus-daemon
		use pppoe && newinitd "${FILESDIR}/patronus-pppoe.initd" patronus-pppoe
		if use wifi-ap; then
			newinitd "${FILESDIR}/patronus-hostapd.initd" patronus-hostapd
			newinitd "${FILESDIR}/patronus-wifi-events.initd" patronus-wifi-events
			newinitd "${FILESDIR}/patronus-wifi-chan.initd" patronus-wifi-chan
		fi
		use wifi-client && newinitd "${FILESDIR}/patronus-wpa.initd" patronus-wpa
		newconfd "${FILESDIR}/patronus.confd" patronus
		if use dashboard; then
			newinitd "${FILESDIR}/patronus-dashboard.initd" patronus-dashboard
			newconfd "${FILESDIR}/patronus-dashboard.confd" patronus-dashboard
		fi
	fi

	# USE=insight: monthly refresh of the DB-IP country + ASN databases
	# (patronus ipdb update) behind the traffic insight page.
	if use insight; then
		keepdir /var/lib/patronus/feeds
		fowners patronus:patronus /var/lib/patronus/feeds
		if use systemd; then
			systemd_dounit "${FILESDIR}/patronus-ipdb.service"
			systemd_dounit "${FILESDIR}/patronus-ipdb.timer"
		fi
		if use openrc; then
			exeinto /etc/cron.monthly
			newexe "${FILESDIR}/patronus-ipdb.cron" patronus-ipdb
		fi
	fi

	# Automatic updates of a full router (patronus autoupdate run): an hourly trigger; the program
	# decides policy / window / night itself (docs/UPDATE-POLICY.md). Policy None (the default
	# of an existing system) = every trigger does nothing and contacts nothing.
	if use systemd; then
		systemd_dounit "${FILESDIR}/patronus-autoupdate.service"
		systemd_dounit "${FILESDIR}/patronus-autoupdate.timer"
	fi
	if use openrc; then
		newinitd "${FILESDIR}/patronus-autoupdate.initd" patronus-autoupdate
		exeinto /etc/cron.hourly
		newexe "${FILESDIR}/patronus-autoupdate.cron" patronus-autoupdate
	fi
	keepdir /var/lib/patronus/autoupdate

	# Install configuration files
	insinto /etc/patronus
	doins "${FILESDIR}/patronus.toml"
	doins "${FILESDIR}/web-auth.toml"
	# the same defaults, outside CONFIG_PROTECT: the base/theirs of the configuration merge on the next update (config_merge)
	insinto /usr/share/patronus/defaults
	doins "${FILESDIR}/patronus.toml" "${FILESDIR}/web-auth.toml"
	# web login = system users: the "patronus" PAM service mirrors the system login
	pamd_mimic_system patronus auth account

	# Create necessary directories
	keepdir /var/lib/patronus
	keepdir /var/log/patronus
	keepdir /etc/patronus/rules.d
	keepdir /etc/patronus/openvpn
	keepdir /etc/patronus/ipsec
	keepdir /etc/patronus/unbound
	keepdir /etc/patronus/certificates
	# patronus-web generates its self-signed TLS cert here on first start
	keepdir /etc/patronus/tls

	# Install web assets if web USE flag is enabled
	if use web; then
		insinto /usr/share/patronus/web
		doins -r "${S}/crates/patronus-web/static" 2>/dev/null || true
	fi

	# Documentation
	dodoc README.md
	dodoc QUICKSTART.md
	dodoc GENTOO-INTEGRATION-COMPLETE.md
	dodoc COMPETITIVE-ANALYSIS.md
	dodoc INNOVATION-ROADMAP.md
	dodoc -r docs/ 2>/dev/null || true

	# Licenses of the Rust crates inside the binaries, compressed (about 1/5 of the text), served by the web UI's
	# "Open-source licenses" page from /usr/share/doc/patronus (setting legal.licenses_file). Generated from the
	# crate sources this build just used (offline); USE=-license-bundle leaves it out and the page says so.
	if use license-bundle; then
		if CARGO_NET_OFFLINE=true python3 ci/third-party-licenses.py \
			--out "${T}/THIRD-PARTY-LICENSES.txt" --gzip; then
			insinto /usr/share/doc/patronus
			doins "${T}/THIRD-PARTY-LICENSES.txt.gz"
		else
			ewarn "could not generate the third-party license list: the web UI's licenses page will say it is not installed"
		fi
	fi

	# Set permissions
	fowners patronus:patronus /var/lib/patronus
	fowners patronus:patronus /var/log/patronus
	fowners patronus:patronus /etc/patronus/openvpn
	fowners patronus:patronus /etc/patronus/ipsec
	fowners patronus:patronus /etc/patronus/unbound
	fowners patronus:patronus /etc/patronus/certificates
	# group patronus so the service user can reach /etc/patronus/tls
	fowners root:patronus /etc/patronus
	# the HA identity and gate services have their own account (least privilege): their files live apart from the web UI's
	if use ha; then
		keepdir /etc/patronus-ha /var/lib/patronus-ha
		fowners root:patronus-ha /etc/patronus-ha
		fperms 0750 /etc/patronus-ha
		fowners patronus-ha:patronus-ha /var/lib/patronus-ha
		fperms 0750 /var/lib/patronus-ha
	fi
	fperms 0750 /etc/patronus
	fperms 0750 /etc/patronus/openvpn
	fperms 0750 /etc/patronus/ipsec
	fperms 0700 /etc/patronus/certificates
	fowners patronus:patronus /etc/patronus/tls
	# Boot menu on installs without boot environments (XFS/ext4/LVM): a kernel install/removal rewrites grub.cfg (sys-kernel/installkernel is built
	# without USE=grub because ZFS boot-environment installs own a static menu), and the menu never waits for a key (fallback chain, retry, restart).
	exeinto /etc/kernel/postinst.d
	newexe "${FILESDIR}/patronus-boot-entry" 91-patronus-boot-entry
	exeinto /etc/kernel/postrm.d
	newexe "${FILESDIR}/patronus-boot-entry" 91-patronus-boot-entry
	exeinto /etc/grub.d
	newexe "${FILESDIR}/patronus-grub-unattended" 11_patronus_unattended
	insinto /etc/conf.d
	newins "${FILESDIR}/patronus-boot-entry.confd" patronus-boot-entry
	fperms 0700 /etc/patronus/tls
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
	# The update rules of this version (docs/UPDATE-POLICY.md): settles whether the update settings are the default or chosen, and renews
	# Portage's track / series masks for them, so an install from a daily image follows Daily until a Stable release passes it and a
	# track with no build follows the nearest one. Never changes what somebody chose, never downgrades (the floor mask). Says in one
	# line what the machine follows. An image build (ROOT set) gets the same from the image ebuild.
	if [[ -z ${ROOT} || ${ROOT} == / ]] && [[ -x ${EPREFIX}/usr/bin/patronus-cli ]]; then
		"${EPREFIX}"/usr/bin/patronus-cli update configure \
			|| ewarn "the update rules were not applied: run 'patronus-cli update configure' as root"
	fi
	# A router whose old failover (v1) was switched off before this update still has the old controller's leftovers: its processes (they outlive
	# the replace: the init script is gone), its WAN guard tables, the site file, the old virtual IPs and settings. Nothing converts them: they are
	# retired, so that nothing of the old pair acts and the HA page starts clean; the pair is made again on this version (docs/HA-MAINTENANCE.md).
	# A router that never ran the old failover has no site file and is not touched; one whose failover is still on refuses (the stop in pkg_pretend).
	if [[ -n ${REPLACING_VERSIONS} && ( -z ${ROOT} || ${ROOT} == / ) && -e ${EPREFIX}/etc/patronus/ha-fence.site && -x ${EPREFIX}/usr/bin/patronus-cli ]]; then
		"${EPREFIX}"/usr/bin/patronus-cli ha-sync retire-v1 \
			|| ewarn "the old failover's leftovers were not retired: run 'patronus-cli ha-sync retire-v1' after switching failover off (docs/HA-MAINTENANCE.md)"
	fi
	# installs without boot environments: every kernel a top-level menu entry (GRUB can fall back to the previous one), then a fresh grub.cfg with the
	# fallback chain. ZFS boot-environment installs (a static menu owned by the installer's hook) and image builds (ROOT set) are left alone.
	if [[ -z ${ROOT} && ! -e /etc/horcrux/be.conf && ! -e /etc/kernel/postinst.d/90-horcrux-be && -f /etc/default/grub ]]; then
		if ! grep -qE '^[[:space:]]*(export[[:space:]]+)?GRUB_DISABLE_SUBMENU=' /etc/default/grub; then
			printf '\n# net-firewall/patronus: every kernel is a top-level boot menu entry, so GRUB falls back to the previous kernel on its own\nGRUB_DISABLE_SUBMENU=y\n' \
				>> /etc/default/grub && elog "/etc/default/grub: GRUB_DISABLE_SUBMENU=y (older kernels are automatic fallbacks)"
		fi
		"${EROOT%/}"/etc/kernel/postinst.d/91-patronus-boot-entry refresh
	fi
	[[ -z ${REPLACING_VERSIONS} ]] && elog "Web UI login: sign in with a SYSTEM user (PAM service /etc/pam.d/patronus) in the patronus-admin or wheel group; there is no built-in admin account and no default password."
	[[ -z ${REPLACING_VERSIONS} ]] && elog "Create the group once:  groupadd -r patronus-admin;  usermod -aG patronus-admin <user>"
	elog "Changed defaults of /etc/patronus/*.toml are merged into your files automatically (patronus-cli config merge --status); there is nothing to etc-update there."
	[[ -z ${REPLACING_VERSIONS} ]] && elog "Roles/groups: the System page (Users & access) or /api/system/settings; an old /etc/patronus/web-auth.toml is imported once. Accounts from before this release stay read-only for one release; the first system administrator login retires the old admin."
	elog "Patronus firewall has been installed."
	elog ""
	# First install only: an update neither repeats the how-to-start text nor touches the services.
	if [[ -z ${REPLACING_VERSIONS} ]]; then
		if use systemd; then
			elog "To start the web interface (systemd):"
			elog "  systemctl start patronus-web"
			elog "  systemctl enable --now patronus-applyd  # lets the web UI start DHCP clients / PPPoE and apply DHCP/DNS/NTP"
			use gitops && elog "  systemctl enable --now patronus-gitops  # GitOps: set [gitops] repo_url in /etc/patronus/patronus.toml first"
			elog "  systemctl enable patronus-web"
			elog ""
			use insight && elog "  systemctl enable --now patronus-ipdb.timer  # monthly DB-IP country/ASN database update (traffic insight)"
			elog "Boot-time apply of the stored config (sysctl, interfaces, routes,"
			elog "firewall/NAT, services; seeds a safe default ruleset on first boot):"
			elog "  systemctl enable --now patronus-firewall   # runs 'patronus apply'"
			elog "  systemctl enable --now patronus-services   # second pass once the network is up: routes + DHCP/DNS/NTP daemons"
		fi
		if use openrc; then
			elog "To start the web interface (OpenRC):"
			elog "  rc-service patronus-web start"
			elog "  rc-update add patronus-web default"
			elog "  rc-update add patronus-applyd default  # lets the web UI start DHCP clients / PPPoE and apply DHCP/DNS/NTP"
			use gitops && elog "  rc-update add patronus-gitops default  # GitOps: set [gitops] repo_url in /etc/patronus/patronus.toml first"
			elog ""
			elog "Boot-time apply of the stored config (OpenRC; runs 'patronus apply'):"
			elog "  rc-update add patronus-firewall boot && rc-service patronus-firewall start"
			elog "  rc-update add patronus-services default   # second pass once the network is up: routes + DHCP/DNS/NTP daemons"
		fi
	fi
	elog ""
	elog "Default web interface: http://localhost:8080"
	elog "Interface roles for the first-boot defaults: [network] in /etc/patronus/patronus.toml"
	elog "Config store: /var/lib/patronus/config.db  ('patronus apply --dry-run' shows what boot applies)"
	elog ""
	elog "Features enabled:"
	use web && elog "  ✓ Web interface"
	use cli && elog "  ✓ CLI tool"
	use dashboard && elog "  ✓ SD-WAN enterprise dashboard (patronus-dashboard, :8443)"
	use api && elog "  ✓ REST API"
	use vpn && use wireguard && elog "  ✓ WireGuard VPN"
	use vpn && use openvpn && elog "  ✓ OpenVPN"
	use vpn && use ipsec && elog "  ✓ IPsec VPN"
	use dns && elog "  ✓ DNS Resolver (Unbound)"
	use dhcp && elog "  ✓ DHCP Server"
	use multiwan && elog "  ✓ Multi-WAN with failover"
	use ha && elog "  ✓ High Availability"
	use intrusion-detection && elog "  ✓ IDS/IPS (Suricata)"
	use qos && elog "  ✓ Traffic Shaping/QoS"
	use certificates && use acme && elog "  ✓ ACME/Let's Encrypt"
	use geoip && elog "  ✓ GeoIP blocking"
	use insight && elog "  ✓ Traffic insight history (country/ASN by DB-IP, CC BY 4.0; monthly update job)"
	elog ""
	elog "See documentation in /usr/share/doc/${PF}/"
	elog ""
	elog "Quick start guide: /usr/share/doc/${PF}/QUICKSTART.md"
	elog "Gentoo integration: /usr/share/doc/${PF}/GENTOO-INTEGRATION-COMPLETE.md"
	patronus_admins_into_portage
}

# Every administrator account (wheel / patronus-admin member, UID 1000..59999) is in the portage group, so equery and eix work for it without
# sudo. The installer creates the first administrator that way; this fixes existing installs on their next update. Idempotent, never removes.
patronus_admins_into_portage() {
	local r=${EROOT%/} g u users=
	[[ -r ${r}/etc/group && -r ${r}/etc/passwd ]] || return 0
	grep -q '^portage:' "${r}/etc/group" || return 0
	for g in wheel patronus-admin; do
		users+=" $(awk -F: -v g="${g}" '$1==g {gsub(",", " ", $4); print $4}' "${r}/etc/group")"
		local gid=$(awk -F: -v g="${g}" '$1==g {print $3}' "${r}/etc/group")
		[[ -n ${gid} ]] && users+=" $(awk -F: -v gid="${gid}" '$4==gid {print $1}' "${r}/etc/passwd")"
	done
	for u in $(printf '%s\n' ${users} | sort -u); do
		awk -F: -v u="${u}" '$1==u && $3>=1000 && $3<60000 {f=1} END {exit !f}' "${r}/etc/passwd" || continue
		awk -F: -v u="${u}" '$1=="portage" {n=split($4, m, ","); for (i=1; i<=n; i++) if (m[i]==u) f=1} END {exit !f}' "${r}/etc/group" && continue
		if gpasswd ${r:+--root "${r}"} -a "${u}" portage >/dev/null; then
			elog "Administrator ${u} added to the portage group (equery, eix without sudo)"
		else
			ewarn "Could not add administrator ${u} to the portage group"
		fi
	done
}
