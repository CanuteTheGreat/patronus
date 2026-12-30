#!/bin/bash
# qemu-testroot.sh <root.squashfs> <out.img> <kmods.tar>: INSIDE the builder image: the shipped Slate root turned into the QEMU malta test root:
# OpenWrt's malta/be modules instead of the ath79 ones (same release), the static gpgv (the NOR roots drop it, the NAND root has it), the WAN of the
# test unit = the emulator's second NIC. Used by qemu-bundle.sh and by the migration gate (the root of the PRESENT image gets the same treatment).
set -euo pipefail
SQ=$1; OUT=$2; KT=$3
KV=$(tar -tf "$KT" | sed -n 's#^\./lib/modules/\([^/]*\)/$#\1#p' | head -1)
T=$(mktemp -d "${TMPDIR:-/tmp}/qtr.XXXXXX"); trap 'rm -rf "$T"' EXIT
unsquashfs -q -d "$T/r" "$SQ" >/dev/null
rm -rf "$T/r/lib/modules" "$T/r/etc/modules.d" "$T/r/etc/modules-boot.d"; mkdir -p "$T/r/lib/modules" "$T/r/etc/modules.d"
[ -x "$T/r/usr/bin/gpgv" ] || install -m755 /rootfs/usr/bin/gpgv "$T/r/usr/bin/gpgv"
tar -xf "$KT" -C "$T/r"; depmod -b "$T/r" "$KV"; : > "$T/r/etc/patronus/qemu-kmods"
sed -i 's/^wan_interfaces *=.*/wan_interfaces = ["eth1"]/' "$T/r/etc/patronus/patronus.toml"; grep -q '^wan_interfaces = \["eth1"\]' "$T/r/etc/patronus/patronus.toml"
mksquashfs "$T/r" "$OUT" -comp xz -b 256K -noappend -no-xattrs -all-root -quiet >/dev/null
