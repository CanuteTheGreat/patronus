#!/usr/bin/env bash
# Netlab: prove kernel state, not just API answers. Builds the SHIPPED
# binaries (patronus-cli as `patronus`, patronus-web), then runs every
# ci/netlab/lane-*.sh inside ONE capped sibling container that builds its own
# network namespaces + veth pairs (`ip netns` needs CAP_SYS_ADMIN; writable
# /proc/sys needs systempaths=unconfined; the container is still capped and
# not --privileged).
#
# Every selected scenario runs even if an earlier one failed; the summary at
# the end lists all failures and the exit code is 1 if there was any.
#
# Usage: ci/netlab/run.sh [scenario ...]
#   default: every lane-*.sh, journey-*.sh, failure-*.sh and upgrade-*.sh.
#   Scenarios source ci/netlab/lib.sh (topology + traffic/kernel assertions).
# Env passed into the container: NETLAB_POWER_CUTS (rounds of
# failure-power-cut.sh). PATRONUS_OLD_DIR=<dir with patronus +
# patronus-web of the previous release> enables the previous-release half of
# upgrade-store.sh (the nightly builds them).
#
# Same sibling-container pattern as ci/privileged-tests.sh: the Forgejo
# runner drops --cap-add from the job container, so the job builds and a
# docker sibling with real capabilities runs the tests.
set -euo pipefail
cd "$(dirname "$0")/../.."

IMAGE=${NETLAB_IMAGE:-catthehacker/ubuntu:act-latest}
C=netlab-${GITHUB_RUN_ID:-local}-$$
OUT=$(mktemp -d)
cleanup() { docker rm -fv "$C" "${C%-retry}" >/dev/null 2>&1 || true; rm -rf "$OUT"; }
trap cleanup EXIT

if [ $# -eq 0 ]; then
  # lanes J (feature pages) and K (SD-WAN edge) run as their own CI job
  # (netlab-features, `run.sh ci/netlab/lane-j-*.sh ci/netlab/lane-k-*.sh`);
  # NETLAB_ALL=1 puts them back into the default set for a full local run.
  set -- ci/netlab/lane-*.sh ci/netlab/journey-*.sh ci/netlab/failure-*.sh ci/netlab/upgrade-*.sh
  if [ -z "${NETLAB_ALL:-}" ]; then
    keep=()
    for s in "$@"; do case "$s" in */lane-j-*|*/lane-k-*|*/lane-n-*|*/lane-s-*|*/lane-t-*|*/lane-y-*) ;; *) keep+=("$s") ;; esac; done
    set -- "${keep[@]}"
  fi
fi

# NETLAB_BIN_DIR: use already-built patronus-cli + patronus-web from there.
BIN=${NETLAB_BIN_DIR:-}
if [ -z "$BIN" ]; then
  cargo build -p patronus-cli -p patronus-web -p patronus-dashboard --bins
  BIN=target/debug
fi
cp "$BIN/patronus-cli" "$OUT/patronus"
cp "$BIN/patronus-web" "$OUT/patronus-web"
# lane K (SD-WAN edge) runs a real dashboard
[ -f "$BIN/patronus-dashboard" ] && cp "$BIN/patronus-dashboard" "$OUT/patronus-dashboard"
for s in "$@"; do cp "$s" "$OUT/"; done
mkdir -p "$OUT/gentoo/net-firewall"
cp -r gentoo/net-firewall/patronus-wan-fence "$OUT/gentoo/net-firewall/"
bash ci/netlab/ha-leases-test.sh
python3 ci/netlab/ha-observer-test.py
<<<<<<< HEAD
cp ci/netlab/lib.sh ci/netlab/netlab-deps.sh "$OUT/"
=======
cp ci/netlab/lib.sh "$OUT/"
# lane Y (lane-y-acme.sh): the Pebble ACME test server and its challenge test server. Their binaries come out of the
# official images (static Go programs, /app), or from NETLAB_PEBBLE_DIR (pebble, pebble-challtestsrv, pebble-config.json).
case " $* " in
  *lane-y-*)
    mkdir -p "$OUT/pebble"
    if [ -n "${NETLAB_PEBBLE_DIR:-}" ]; then
      cp "$NETLAB_PEBBLE_DIR"/pebble "$NETLAB_PEBBLE_DIR"/pebble-challtestsrv "$NETLAB_PEBBLE_DIR"/pebble-config.json "$OUT/pebble/"
    else
      for img in pebble pebble-challtestsrv; do
        pc=$(docker create --platform "$(case "$(uname -m)" in x86_64) echo linux/amd64 ;; *) echo linux/arm64 ;; esac)" "ghcr.io/letsencrypt/$img:latest")
        docker cp "$pc:/app" "$OUT/pebble/$img"
        [ "$img" = pebble ] && docker cp "$pc:/test/config/pebble-config.json" "$OUT/pebble/"
        docker rm "$pc" >/dev/null
      done
    fi
    chmod +x "$OUT/pebble/pebble" "$OUT/pebble/pebble-challtestsrv"
    ;;
esac
>>>>>>> 4bc1f986 (certs: renew short-lived certificates at a third of their life; netlab lane Y (Pebble))
cp -r ci/netlab/fixtures "$OUT/"
# upgrade-config-merge.sh: the shipped config templates and the image ebuild whose merge shell it runs
mkdir -p "$OUT/src/gentoo/net-firewall/patronus/files" "$OUT/src/gentoo/live-iso/project/image"
cp gentoo/net-firewall/patronus/files/patronus.toml gentoo/net-firewall/patronus/files/web-auth.toml "$OUT/src/gentoo/net-firewall/patronus/files/"
cp gentoo/live-iso/project/image/patronus-image.ebuild "$OUT/src/gentoo/live-iso/project/image/"
# lane T UI scenario drives this Playwright script
cp ci/guest-page-e2e.py "$OUT/"
# lane U UI scenario (dashboard widgets, activity page, port test) drives this Playwright script (+ the vendored axe-core)
cp ci/dashboard-page-e2e.py ci/search-page-e2e.py ci/a11y/vendor/axe.min.js "$OUT/"
cp ci/firewall-rules-page-e2e.py "$OUT/"
# lane N reverse proxy UI scenario
cp ci/revproxy-page-e2e.py "$OUT/"
# lane J Kea DDNS UI scenario
cp ci/kea-ddns-page-e2e.py "$OUT/"
# lane N plugin settings UI scenario (lane-n-plugin-settings.sh) drives this Playwright script
cp ci/plugin-settings-e2e.py "$OUT/"
# lane J NTP UI scenario
cp ci/ntp-page-e2e.py ci/setup-wizard-e2e.py "$OUT/"
cp ci/dns-filter-e2e.py "$OUT/"
cp ci/dns-groups-e2e.py "$OUT/"
cp ci/ids-page-e2e.py "$OUT/"
# lane W packages UI scenario (lane-w-packages-ui.sh)
cp ci/packages-page-e2e.py "$OUT/"
# lane H system log viewer UI scenario drives this Playwright script
cp ci/syslog-page-e2e.py "$OUT/"
# lane J XDP data plane: the shipped BPF program source
cp crates/patronus-ebpf/src/xdp_firewall.bpf.c "$OUT/"
OLD_ENV=
if [ -n "${PATRONUS_OLD_DIR:-}" ]; then
  mkdir -p "$OUT/old"
  cp "$PATRONUS_OLD_DIR/patronus" "$PATRONUS_OLD_DIR/patronus-web" "$OUT/old/"
  [ -f "$PATRONUS_OLD_DIR/version" ] && cp "$PATRONUS_OLD_DIR/version" "$OUT/old-version"
  OLD_ENV="export PATRONUS_OLD_BIN=/t/old/patronus PATRONUS_OLD_WEB=/t/old/patronus-web"
fi
names=$(for s in "$@"; do basename "$s"; done | tr '\n' ' ')

cat > "$OUT/inner.sh" <<INNER
set -euo pipefail
<<<<<<< HEAD
# The packages, parked binaries and Playwright Firefox the scenarios need: already in the image when NETLAB_IMAGE is
# the prebuilt netlab base image (ci/netlab/netlab-image.sh; /etc/netlab-deps.done marks it), else installed now.
[ -f /etc/netlab-deps.done ] || bash /t/netlab-deps.sh
=======
export DEBIAN_FRONTEND=noninteractive
rm -f /etc/apt/sources.list.d/*ppa*.list /etc/apt/sources.list.d/*ppa*.sources
# installing a daemon package must not start it in this container (the
# scenarios start what they test, in their own namespaces)
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod +x /usr/sbin/policy-rc.d
for i in 1 2 3; do apt-get update -qq && break; [ "\$i" = 3 ] && exit 1; sleep 15; done
apt-get install -y -qq nftables keepalived isc-dhcp-client iproute2 curl python3 dnsmasq-base conntrack sqlite3 iputils-ping tcpdump traceroute openssh-server openssh-client busybox openssl >/dev/null
# lane J feature scenarios: rsyslog (syslog), softflowd (NetFlow), igmpproxy, avahi-daemon (mDNS), tayga + unbound
# (NAT64/DNS64), xl2tpd + ppp (L2TP), suricata (IDS/IPS), frr (BGP/OSPF)
apt-get install -y -qq --no-install-recommends rsyslog softflowd igmpproxy tayga unbound xl2tpd ppp suricata frr avahi-daemon >/dev/null
# lane N LDAP login: OpenLDAP (preseeded so the postinst needs no questions); installed here
# because scenarios that ran before it leave the container without working DNS
apt-get install -y -qq debconf-utils >/dev/null
printf 'slapd slapd/password1 password Ldap-Admin-Pw-1\\nslapd slapd/password2 password Ldap-Admin-Pw-1\\nslapd slapd/domain string example.net\\nslapd shared/organization string Example\\nslapd slapd/no_configuration boolean false\\n' | debconf-set-selections
apt-get install -y -qq slapd ldap-utils >/dev/null
# lane N scenarios (OpenVPN, Squid, UPnP, DHCPv6-PD): installed here while DNS still works
apt-get install -y -qq --no-install-recommends openvpn squid miniupnpc radvd isc-dhcp-server git udhcpc >/dev/null
# lane J Kea DDNS (lane-j-kea-ddns*.sh): Kea DHCPv4 + its DDNS daemon, BIND as the external RFC 2136 server. Kea's DHCP binary is
# parked under another name: with it on its path the DHCP applier's auto backend would pick Kea in every other lane (they run dnsmasq)
apt-get install -y -qq --no-install-recommends kea-dhcp4-server kea-dhcp-ddns-server bind9 >/dev/null
mv /usr/sbin/kea-dhcp4 /usr/sbin/kea-dhcp4.parked
apt-get install -y -qq --no-install-recommends miniupnpd-nftables >/dev/null 2>&1 || apt-get install -y -qq --no-install-recommends miniupnpd >/dev/null
apt-get install -y -qq dhcpcd-base >/dev/null 2>&1 || apt-get install -y -qq dhcpcd5 >/dev/null 2>&1 || apt-get install -y -qq dhcpcd >/dev/null
# lane N reverse proxy (lane-n-reverse-proxy*.sh): HAProxy, installed here while DNS still works
apt-get install -y -qq --no-install-recommends haproxy >/dev/null
# wg(8) only; its "recommends" would pull wireguard-dkms + kernel headers
apt-get install -y -qq --no-install-recommends wireguard-tools >/dev/null
# HOST AppArmor path-attached profiles (Ubuntu runners with wg, wg-quick, bgpd, ospfd, ... loaded) capture this
# container's execs even under apparmor=unconfined and then deny /t/... and /run/frr/peer ("fopen: Permission
# denied" from wg syncconf, "Can't create pid lock file" from bgpd -N peer). Attachment follows the RESOLVED
# path, so move the binaries to a path no profile names and leave symlinks behind: every caller keeps using
# /usr/bin/wg and /usr/lib/frr/* and the execs run unconfined. Harmless on hosts without those profiles.
mkdir -p /usr/local/lib/netlab-bin
for b in wg wg-quick; do
  p=\$(command -v \$b) || continue
  [ -L "\$p" ] || { mv "\$p" /usr/local/lib/netlab-bin/\$b && ln -s /usr/local/lib/netlab-bin/\$b "\$p"; }
done
if [ -d /usr/lib/frr ] && [ ! -L /usr/lib/frr ]; then
  cp -a /usr/lib/frr /usr/local/lib/netlab-bin/frr && rm -rf /usr/lib/frr && ln -s /usr/local/lib/netlab-bin/frr /usr/lib/frr
fi
# lane F IPsec road warriors (lane-f-ipsec-rw.sh): strongSwan server + a second charon as the client
apt-get install -y -qq --no-install-recommends strongswan-swanctl charon-systemd libcharon-extra-plugins libcharon-extauth-plugins libstrongswan-extra-plugins libstrongswan-standard-plugins openssl >/dev/null
# lane J NTP (lane-j-ntp*.sh): chrony + gpsd (not started here; the scenario's rc-service stand-in runs them)
apt-get install -y -qq --no-install-recommends chrony gpsd gpsd-clients >/dev/null
# lane J XDP data plane (lane-j-xdp.sh): clang (BPF target), libbpf, headers
apt-get install -y -qq --no-install-recommends clang gcc libc6-dev libbpf-dev linux-libc-dev libelf-dev zlib1g-dev >/dev/null
# lane T UI (lane-t-guest-ui.sh): Playwright + Firefox are installed HERE, with the other packages while DNS
# still works (scenarios that run before lane T leave this container without name resolution, which made the
# lane's own live pip fetch fail: "Could not find a version that satisfies the requirement playwright").
apt-get install -y -qq --no-install-recommends python3-venv python3-pip >/dev/null
python3 -m venv /opt/pw
pw_ok=0
for i in 1 2 3; do
  if /opt/pw/bin/pip install -q playwright && /opt/pw/bin/playwright install --with-deps firefox >/dev/null 2>&1; then pw_ok=1; break; fi
  sleep 15
done
[ "\$pw_ok" = 1 ] || rm -rf /opt/pw
>>>>>>> 4bc1f986 (certs: renew short-lived certificates at a third of their life; netlab lane Y (Pebble))
export NETLAB_POWER_CUTS=${NETLAB_POWER_CUTS:-4}
$OLD_ENV
echo "--- netlab container: \$(uname -m), kernel \$(uname -r)"
grep Cap /proc/self/status
ip netns add probe && ip netns del probe && echo "network namespaces: ok"
cd /t
# scenarios share this container: leave nothing of the previous one behind
# (lanes J/K stop their own daemons but not the lib.sh DNS/HTTP helpers)
scrub() { pkill -f 'nl-dnsmasq.pid' 2>/dev/null || true; pkill -f '/t/(nl|lb)-[a-z0-9]+[.]py' 2>/dev/null || true; pkill -x 'suricata|watchfrr|bgpd|ospfd|zebra|staticd|mgmtd|xl2tpd|softflowd|igmpproxy|tayga|unbound|rsyslogd|patronus-web|patronus-dashboard|charon-systemd|dhcpcd|dhcpd|radvd' 2>/dev/null || true; rm -f /tmp/charon-rtr.pid /run/charon.vici /run/charon-client.vici; for n in \$(ip netns list | cut -d' ' -f1); do ip netns del "\$n" 2>/dev/null || true; done; sleep 1; }
# Run EVERY scenario even when one fails (one failing scenario used to hide
# all the ones after it) and fail the job at the end listing each failure.
failed=""; passed=0
for s in $names; do
  scrub; echo "##### \$s"; start=\$(date +%s)
  if bash "/t/\$s"; then
    passed=\$((passed + 1)); echo "##### \$s passed in \$((\$(date +%s) - start)) s"
  else
    rc=\$?; failed="\$failed \$s"; echo "##### \$s FAILED (exit \$rc) after \$((\$(date +%s) - start)) s"
  fi
done
echo "##### netlab summary: \$passed passed, \$(echo \$failed | wc -w) failed"
if [ -n "\$failed" ]; then
  for f in \$failed; do echo "##### FAILED: \$f"; done
  exit 1
fi
INNER

case "$(uname -m)" in
  x86_64) PLATFORM=linux/amd64 ;;
  aarch64|arm64) PLATFORM=linux/arm64 ;;
  *) echo "unsupported build arch $(uname -m)"; exit 1 ;;
esac
# /dev/ppp lets the lane C test run a real PPPoE session (pppd needs it);
# fall back to no device on a host without the ppp driver.
# --device paths are resolved by the docker daemon on the HOST, so do not test
# for them inside this (job) container: a runner job container usually has no
# /dev/ppp even though the host does (create falls back below if it lacks it)
DEVS=(--device /dev/ppp --device /dev/net/tun)
# `docker create` accepts --device for a node that does not exist; the daemon only fails at
# `docker start` ("error gathering device information while adding custom device /dev/ppp"),
# which `docker start -a || true` hid behind exit 128 (run 1002, job on a runner whose host had
# not loaded ppp_generic). Probe the devices the way the real container will use them; if a node
# is missing, load the driver and create the node on the HOST from a throwaway privileged
# container (same nsenter trick as the Docker Desktop fstrim step), and probe again.
devs_ok() {
  docker run --rm ${DEVS[@]+"${DEVS[@]}"} --entrypoint true "$IMAGE" >/dev/null 2>&1
}
ensure_devices() {
  devs_ok && return 0
  echo "netlab: the host lacks /dev/ppp or /dev/net/tun for the container; loading the drivers on the host"
  docker run --rm --privileged --pid=host --entrypoint sh "$IMAGE" -c \
    'nsenter --target 1 --mount --uts --ipc --net -- sh -c "modprobe ppp_generic; modprobe pppoe; modprobe tun; [ -c /dev/ppp ] || mknod /dev/ppp c 108 0; [ -c /dev/net/tun ] || { mkdir -p /dev/net; mknod /dev/net/tun c 10 200; }"' 2>&1 || true
  if devs_ok; then echo "netlab: /dev/ppp and /dev/net/tun are available now"; return 0; fi
  echo "netlab: /dev/ppp or /dev/net/tun still missing on this runner host (no ppp/tun driver for its kernel): the scenarios that need them will fail"
  DEVS=()
}
create() {
  # nofile=1073741816 = what docker gives containers on a systemd host with LimitNOFILE=infinity (lab CI guests):
  # every runner now tests that case, lib.sh lowers the limit for the daemons it starts
  docker create --name "$C" --platform "$PLATFORM" \
    --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN ${DEVS[@]+"${DEVS[@]}"} "$@" \
    --security-opt apparmor=unconfined --security-opt systempaths=unconfined \
    --ulimit nofile=1073741816:1073741816 \
    --memory 2g --memory-swap 2g --cpus 2 -w /t "$IMAGE" bash /t/inner.sh >/dev/null
}
run_container() {
  # a docker create that fails for a moment (daemon busy, a name still being released) used to drop
  # /dev/ppp silently and fail lane-c-interfaces much later with "Couldn't open the /dev/ppp device":
  # retry, show docker's own error, and only then fall back to no devices
  local try cerr=""
  for try in 1 2 3; do
    if cerr=$(create 2>&1); then break; fi
    docker rm -fv "$C" >/dev/null 2>&1 || true
    [ "$try" = 3 ] && { echo "netlab: could not pass /dev/ppp and /dev/net/tun to the container after 3 tries: $cerr"; DEVS=(); create; }
    sleep 5
  done
  docker cp "$OUT/." "$C:/t/"
  docker start -a "$C" || true
  rc=$(docker inspect -f '{{.State.ExitCode}}' "$C")
}
ensure_devices
run_container
# Exit 137 = SIGKILL. When it was the kernel's OOM killer (the 2g cap) that is
# a real problem and says so; when something outside killed the container (a
# runner restart, another job's cleanup of "orphan" containers) nothing is
# wrong with the code under test: run everything once more.
if [ "$rc" = 137 ]; then
  if [ "$(docker inspect -f '{{.State.OOMKilled}}' "$C")" = true ]; then
    echo "netlab: the container was killed by the OOM killer (memory cap 2g): a scenario or the build leaks memory"
  else
    echo "netlab: the container was killed from outside (exit 137, not OOM); running all scenarios once more"
    # the killed container may still be mid-removal (the thing that killed it
    # is often a cleanup of "orphans"), so the old name can stay taken for a
    # while: the second run gets a fresh name (cleanup removes both)
    docker rm -fv "$C" >/dev/null 2>&1 || true
    C="$C-retry"
    run_container
  fi
fi
exit "$rc"
