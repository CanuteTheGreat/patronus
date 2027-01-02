# Patronus — Gentoo-native container build
#
# Builds Patronus the way it's meant to be installed: through Portage
# against the project's own overlay in gentoo/net-firewall/patronus, with
# real USE flags controlling what actually gets compiled in (nftables vs
# iptables, wireguard vs openvpn vs ipsec, monitoring backends, etc.) —
# not a fixed cargo build with everything baked in.
#
# Override USE flags at build time, e.g.:
#   docker build --build-arg PATRONUS_USE="web cli api nftables wireguard" .

ARG CI_BASE_IMAGE=gentoo/stage3:amd64-systemd
# Dependency resolution (the `emerge --onlydeps` layer below, ~13 min) reads only the overlay's ebuilds, Manifests,
# metadata.xml, profiles/ and metadata/. This stage keeps just those, so a change anywhere else under gentoo/ (live-iso,
# catalyst, service files in files/ ...) leaves that layer in the shared BuildKit cache instead of redoing it. The full
# overlay is copied after it, so every later step sees exactly what it saw before.
FROM ${CI_BASE_IMAGE} AS overlay-deps
COPY gentoo /g
RUN find /g -type f ! -name '*.ebuild' ! -name Manifest ! -name metadata.xml ! -path '/g/profiles/*' ! -path '/g/metadata/*' ! -path '/g/eclass/*' -delete && rm -rf /g/live-iso /g/catalyst /g/docker

FROM ${CI_BASE_IMAGE} AS builder

ARG PATRONUS_USE="web cli api dashboard nftables wireguard multiwan monitoring prometheus backup systemd"

# Portage's default FEATURES include ipc-sandbox/network-sandbox/pid-sandbox,
# which call unshare(2) to create new namespaces per sandboxed action. Inside
# a `docker build` layer there's no CAP_SYS_ADMIN, so every one of those calls
# fails with EPERM -- and instead of failing fast, Portage just retries the
# unshare repeatedly (visible in CI logs as a flood of "Unable to unshare:
# EPERM" every few seconds), burning the whole job timeout without making
# real progress. Disable the namespace-based sandbox features here.
#
# Also disable the base ptrace-based sandbox (FEATURES=sandbox/usersandbox):
# it misreads process personality bits under binfmt_misc/QEMU (ARM64 Linux
# hosts) and under Rosetta 2 (Apple Silicon Docker Desktop), aborting any
# package with a Rust/Go build-script subprocess (e.g. dev-lang/go) with
# "unknown x86_64 (CS) personality" / SIGABRT -- confirmed live in run #141
# (dev-lang/go-1.26.7 compile phase). Known sandbox-vs-emulation
# incompatibility, not a package bug. Already fixed this exact way in
# gentoo/docker/Dockerfile.iso-builder; this just ports the same fix here.
RUN echo 'FEATURES="${FEATURES} -sandbox -usersandbox -ipc-sandbox -network-sandbox -pid-sandbox"' \
    >> /etc/portage/make.conf

# cargo.eclass runs cargo with -v (one "Running rustc ..." line of ~2 KB per unit, 1049 units) and a progress bar line per unit:
# the runner keeps only the first 2 MiB of a job log, so the log ended 2 minutes into a 30 to 80 minute compile (runs 73610,
# 74576, 74125) and nothing showed where the time went. Quiet cargo prints each "Compiling" and the errors; the compiler
# flags and the result are unchanged (ci/image-ops/ab-package.sh compares the installed files).
RUN echo 'CARGO_TERM_VERBOSE=false' >> /etc/portage/make.conf && echo 'CARGO_TERM_PROGRESS_WHEN=never' >> /etc/portage/make.conf

RUN emerge-webrsync

# Register this project's own overlay as a local Portage repo (already a
# fully self-contained repo: has its own metadata/layout.conf + profiles/repo_name)
COPY --from=overlay-deps /g /var/db/repos/patronus-overlay
# Build-host checkouts of gentoo/ have occasionally had some subdirectories
# end up mode 700 from a restrictive local umask; COPY preserves that
# as-is. Portage sources ebuilds as an unprivileged sandbox user, so a
# non-world-readable/traversable overlay dir fails with "Permission denied"
# at the depend phase regardless of who owns it -- make the overlay
# world-readable/traversable so the build doesn't depend on the checkout's
# local directory permissions.
RUN chmod -R a+rX /var/db/repos/patronus-overlay
RUN mkdir -p /etc/portage/repos.conf && \
    printf '[patronus]\nlocation = /var/db/repos/patronus-overlay\npriority = 50\n' \
    > /etc/portage/repos.conf/patronus-overlay.conf

RUN echo "net-firewall/patronus ${PATRONUS_USE} -openrc" > /etc/portage/package.use/patronus-docker-build
RUN echo "net-firewall/patronus ~amd64" > /etc/portage/package.accept_keywords/patronus && \
    echo "=net-firewall/patronus-9999 **" >> /etc/portage/package.accept_keywords/patronus
# USE=intrusion-detection (the a11y gate opens the IDS pages) needs Suricata, which Gentoo keeps ~amd64
RUN printf "net-analyzer/suricata ~amd64\nnet-libs/libhtp ~amd64\n" >> /etc/portage/package.accept_keywords/patronus

# Install patronus's DEPENDENCIES only (Go/Rust toolchains, libs, etc.)
# before copying any application source. Ebuild DEPEND/RDEPEND metadata
# comes from the overlay .ebuild file (already present above), not from the
# source tree, so this layer is cache-stable across ordinary commits and
# only re-runs when the ebuild/overlay/USE flags actually change. This is
# what actually fixes the "every commit re-emerges the whole toolchain from
# scratch" problem -- a .dockerignore .git/ exclusion alone was NOT enough,
# because the expensive dependency build was previously gated behind the
# full-source COPY below, not behind the (rarely-changing) ebuild metadata.
RUN emerge --verbose --autounmask-write --onlydeps net-firewall/patronus && \
    etc-update --automode -5 || true

# The live ebuild (patronus-9999) fetches via git-r3 from this project's own
# repo (git.canutethegreat.com); for a from-source container build we vendor
# the working tree directly instead, so the image always reflects what's
# actually in this checkout, not whatever HEAD happens to be upstream. A
# versioned release ebuild (patronus-0.1.0, tag v0.1.0) also exists in this
# overlay for users who want a pinned, non-live install outside Docker.
# the whole overlay for the steps that follow (the layer above only needed the ebuilds)
COPY gentoo /var/db/repos/patronus-overlay
RUN chmod -R a+rX /var/db/repos/patronus-overlay

# (No `COPY . /usr/src/patronus` + `cargo vendor` any more: nothing read /usr/src/patronus or /var/cache/distfiles/patronus-vendor,
# the ebuild fetches the commit itself (git-r3) and vendors its own crates. They cost 13 to 50 s of `cargo vendor` per run and a
# source + vendor layer the image export had to write; the build context is now only gentoo/.)

# The live (9999) ebuild is git-r3: it clones EGIT_REPO_URI, so without an override this image builds
# whatever the remote's default branch HEAD is, NOT the commit under test. (The earlier
# EGIT_OVERRIDE_REPO_PATRONUS never matched: git-r3 names the override after the repository id,
# CANUTETHEGREAT_PATRONUS, and a local override would need a .git/, which .dockerignore strips.) CI passes
# the commit under test; it is on the remote because the branch is pushed. Empty = track the default
# branch HEAD (local `docker build .`).
ARG PATRONUS_COMMIT=""
ARG PATRONUS_BRANCH=""
# git-r3 only fetches HEAD (+tags) unless a branch is named, and a commit that is not on it cannot be referenced: name the branch too.
ENV EGIT_OVERRIDE_COMMIT_CANUTETHEGREAT_PATRONUS=${PATRONUS_COMMIT} EGIT_OVERRIDE_BRANCH_CANUTETHEGREAT_PATRONUS=${PATRONUS_BRANCH}

# Dependencies are already merged above, so this now only builds and links
# patronus itself -- the part that's actually supposed to run on every commit.
RUN emerge --verbose net-firewall/patronus

# --- Runtime --------------------------------------------------------------
# NOTE: this intentionally does NOT copy just the patronus-web binary into
# a fresh, bare gentoo/stage3 stage. net-firewall/patronus's RDEPEND
# includes net-firewall/nftables (see gentoo/net-firewall/patronus/
# patronus-9999.ebuild, USE=nftables is on by default) because every
# nft-invoking code path (patronus-web, patronus-firewall, patronus-network,
# patronus-captiveportal -- all shell out to `nft` by PATH lookup, e.g.
# patronus-firewall/src/nftables.rs) needs the real `nft` binary and its
# shared-library dependencies (libnftnl, libmnl, ...) present at runtime.
#
# A prior version of this Dockerfile copied only
# /usr/bin/patronus-web + /etc/patronus + /var/lib/patronus into a bare
# `FROM gentoo/stage3:amd64-systemd` stage, silently dropping every other
# RDEPEND nftables actually needs. The container booted and served HTTP
# fine until the first firewall-initializing request, which failed with
# "Failed to execute nft script: Broken pipe (os error 32)" -- `nft` was
# never on PATH in that stage at all, so a request to invoke it ended up
# spawning (and immediately losing) a shell that couldn't exec it. This
# wasn't CI flakiness, it reproduced on every single build (see run #311,
# task 7990's Smoke-test-the-built-image step) and would have broken any
# real deployment of this image identically.
#
# Fix: ship the actual builder stage's root filesystem instead of a
# fresh/bare one. The builder already ran a real `emerge` of
# net-firewall/patronus, which pulled in net-firewall/nftables (and
# everything *it* depends on) as a genuine Portage-resolved RDEPEND --
# there is no path-guessing involved in "which .so files does nft need"
# because the builder environment is the one that actually linked it.
# This trades image size (full Portage tree / build toolchain still
# present) for correctness; revisit with a real multi-stage COPY (binary
# + `qlist -e net-firewall/nftables`-derived file list) if image size
# ever becomes a concrete problem.
RUN useradd -r -u 1000 -m -s /bin/bash patronus 2>/dev/null || true && \
    chown -R patronus:patronus /etc/patronus /var/lib/patronus /var/log/patronus 2>/dev/null || true && \
    mkdir -p /etc/patronus/tls && chown patronus:patronus /etc/patronus/tls && \
    mkdir -p /data /app/static && chown patronus:patronus /data /app /app/static

# Grant CAP_NET_ADMIN/CAP_NET_RAW to the real nft binary via file
# capabilities, so the non-root patronus user can still create/manage
# nftables table/chains.
#
# docker-compose.yml runs this container as USER patronus (non-root) with
# only cap_add: [NET_ADMIN, NET_RAW] -- but docker/compose's cap_add only
# ever populates the capability BOUNDING set for a non-root exec'd process;
# CapEff/CapPrm/CapAmb for a non-root user stay all-zero regardless
# (confirmed via /proc/self/status) unless something grants effective
# capabilities at exec time. Without this, rule_manager.initialize() at
# startup (crates/patronus-web/src/main.rs) crash-loops the whole container
# with "Operation not permitted" from the nft netlink call.
#
# patronus-web never touches netlink directly -- every nftables operation
# shells out to a real `nft` subprocess (patronus-firewall/src/nftables.rs,
# execute_nft_command/execute_nft_script both use Command::new("nft")) -- so
# the capability has to live on the `nft` binary's file capabilities, not on
# patronus-web itself. A file capability's effective bit is honored at exec
# as long as that capability is still present in the process's capability
# bounding set, which cap_add does provide, so this works without root.
#
# This runs in the same stage that ships as the final image (no
# COPY --from=builder step since this Dockerfile already reuses the builder
# stage as runtime), so the xattr-based file capability survives into the
# image layer -- setcap via a tar-based COPY --from often does not.
# wg needs CAP_NET_ADMIN too, or `wg show all dump` fails with EPERM once
# any WireGuard interface exists and the VPN page/peers API return 503.
# conntrack (USE=web) likewise, or the Monitoring page's top-connections
# table is unreadable on kernels without /proc/net/nf_conntrack.
# ip (iproute2) as well: routes/gateways/multi-WAN (`ip route`, `ip rule`) and
# WireGuard tunnels (`ip link add ... type wireguard`, addresses) are
# applied by patronus-web itself here (no root patronus-applyd in the
# image), and without it every gateway or tunnel add failed with "RTNETLINK
# answers: Operation not permitted". setcap needs the real file, not the
# /usr/sbin -> /usr/bin merged-usr path. ci/container-as-shipped.sh proves
# it from the API of the image run exactly like docker-compose.yml.
# IPsec has no capability path (/etc/swanctl + charon need root): without
# applyd the API refuses it with 501 and the VPN page says why.
RUN emerge --verbose sys-libs/libcap && \
    setcap cap_net_admin,cap_net_raw+eip "$(command -v nft)" && \
    setcap cap_net_admin+eip "$(command -v wg)" && \
    setcap cap_net_admin+eip "$(readlink -f "$(command -v ip)")" && \
    getcap "$(readlink -f "$(command -v ip)")" | grep -q cap_net_admin && \
    if ct=$(command -v conntrack); then setcap cap_net_admin+eip "$ct" && getcap "$ct"; fi && \
    getcap "$(command -v nft)" "$(command -v wg)"


# no root broker in the image: web login accounts are passwd/group/shadow
# files the patronus user owns (patronus users add-local-account)
ENV PATRONUS_AUTH_ETC=/var/lib/patronus/auth
# Unprivileged user cannot bind <1024: listen on 8443 inside the container, published as 443 (docker-compose.yml, docs/WEB-UI-LISTENERS.md).
ENV PATRONUS_HTTPS_PORT=8443 PATRONUS_HTTP_REDIRECT_PORT=0
USER patronus
WORKDIR /home/patronus
EXPOSE 8443 51820/udp

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -kf https://localhost:8443/ || exit 1

# The same image also carries patronus-dashboard (USE=dashboard), which
# docker-compose.ha.yml runs with `command: patronus-dashboard`,
# `working_dir: /app` and its data under /data.
CMD ["patronus-web"]
