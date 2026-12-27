# The box of the power-cut tests: QEMU/KVM, OVMF, ssh, git (the test mirrors), gpg (the test binary-package key).
# Run with --device /dev/kvm --device /dev/net/tun --cap-add NET_ADMIN (the LAN client is a tap device in the box's own network namespace).
FROM ubuntu:24.04
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-system-x86 qemu-utils ovmf xorriso python3 openssh-client openssl mtools dosfstools curl gnupg socat iproute2 sqlite3 git zstd rsync >/dev/null && rm -rf /var/lib/apt/lists/*
