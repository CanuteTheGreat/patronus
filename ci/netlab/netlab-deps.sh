#!/usr/bin/env bash
# Everything the netlab scenarios need inside their sibling container (packages, parked/relocated binaries,
# Playwright Firefox). Used two ways: baked into the image by netlab-base.Dockerfile (ci/netlab/netlab-image.sh;
# run.sh then skips it because /etc/netlab-deps.done exists) and, when no prebuilt image is available, run
# inside the container by run.sh exactly as before. Extracted unchanged from run.sh's inner script.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
rm -f /etc/apt/sources.list.d/*ppa*.list /etc/apt/sources.list.d/*ppa*.sources
# installing a daemon package must not start it in this container (the
# scenarios start what they test, in their own namespaces)
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod +x /usr/sbin/policy-rc.d
for i in 1 2 3; do apt-get update -qq && break; [ "$i" = 3 ] && exit 1; sleep 15; done
apt-get install -y -qq nftables keepalived isc-dhcp-client iproute2 curl python3 dnsmasq-base conntrack sqlite3 iputils-ping tcpdump traceroute openssh-server openssh-client busybox openssl >/dev/null
# lane J feature scenarios: rsyslog (syslog), softflowd (NetFlow), igmpproxy, avahi-daemon (mDNS), tayga + unbound
# (NAT64/DNS64), xl2tpd + ppp (L2TP), suricata (IDS/IPS), frr (BGP/OSPF)
apt-get install -y -qq --no-install-recommends rsyslog softflowd igmpproxy tayga unbound xl2tpd ppp suricata frr avahi-daemon >/dev/null
# lane N LDAP login: OpenLDAP (preseeded so the postinst needs no questions); installed here
# because scenarios that ran before it leave the container without working DNS
apt-get install -y -qq debconf-utils >/dev/null
printf 'slapd slapd/password1 password Ldap-Admin-Pw-1\nslapd slapd/password2 password Ldap-Admin-Pw-1\nslapd slapd/domain string example.net\nslapd shared/organization string Example\nslapd slapd/no_configuration boolean false\n' | debconf-set-selections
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
  p=$(command -v $b) || continue
  [ -L "$p" ] || { mv "$p" /usr/local/lib/netlab-bin/$b && ln -s /usr/local/lib/netlab-bin/$b "$p"; }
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
[ "$pw_ok" = 1 ] || rm -rf /opt/pw
touch /etc/netlab-deps.done
