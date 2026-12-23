# Lab image for the Network e2e: the web UI's runtime libraries, the DHCP and DNS programs, and a tiny OpenRC-style
# service shim (the container has no init). The web UI really starts dnsmasq/unbound through it.
FROM debian:bookworm
RUN apt-get update -qq && apt-get install -y -qq libssl3 libmnl0 libnftnl11 libelf1 zlib1g nftables iproute2 ca-certificates procps dnsmasq-base dnsmasq unbound >/dev/null 2>&1 && rm -rf /var/lib/apt/lists/*
COPY rc-service rc-update /usr/local/bin/
RUN chmod +x /usr/local/bin/rc-service /usr/local/bin/rc-update && ln -sf /usr/local/bin/rc-service /usr/sbin/rc-service
