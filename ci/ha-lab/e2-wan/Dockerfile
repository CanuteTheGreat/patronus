# E2 lab image: everything the harness needs, nothing from the product tree.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      iproute2 nftables conntrack conntrackd dhcpcd-base tcpdump python3 iputils-ping procps util-linux kmod ca-certificates \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /var/lib/dhcpcd /run/dhcpcd
