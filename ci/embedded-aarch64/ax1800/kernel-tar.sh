#!/bin/sh
# kernel-tar.sh <out.tar.xz> [cache-dir]: the content of the lane package sys-kernel/patronus-kernel-ax1800 (docs/embedded-routers.md 14.8):
# the board's FIT kernel (OpenWrt, byte for byte) and every module of that kernel (stock modules + the pinned netfilter kmods + the rebuilt
# Wi-Fi modules, depmod'ed), exactly what assemble.sh used to put into the image by itself. The ebuild in gentoo-binhost (overlay-boards)
# fetches this tar by URL + sha256 and installs it; assemble.sh now takes kernel and modules from the lane's gpkg, so image and lane agree.
# Needs: curl, tar, unsquashfs, apk (apk-tools 3, fetch-kmods.sh), depmod. Firmware (IPQ6018, ath11k board data) stays in the base image;
# a unit's calibration data is never part of any package (it is made on the device by ath11k-caldata).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$(readlink -f "${1:?usage: kernel-tar.sh <out.tar.xz> [cache]}"); C=${2:-${KMOD_CACHE:-./kmod-cache}}
mkdir -p "$C/stock"; eval "$(sh "$HERE/fetch-stock.sh" "$C/stock")"
W=$(mktemp -d "${TMPDIR:-/tmp}/ktar.XXXXXX"); trap 'rm -rf "$W"' EXIT
R=$W/root; mkdir -p "$R/lib" "$R/usr/share/patronus/kernel" "$R/usr/share/patronus/pkg"
KV=$(ls "$STOCK_ROOT/lib/modules")
cp -a "$STOCK_ROOT/lib/modules" "$R/lib/"; mkdir -p "$R/etc/modules.d"; cp -a "$STOCK_ROOT"/etc/modules.d/. "$R/etc/modules.d/"
sh "$HERE/fetch-kmods.sh" board "$R" "$C"
sh "$HERE/wifi-kmods/fetch.sh" "$R" "$C"
{ /sbin/depmod -b "$R" "$KV" || depmod -b "$R" "$KV"; } 2>/dev/null || true
[ -s "$R/lib/modules/$KV/modules.dep" ] || { echo "kernel-tar: depmod failed"; exit 1; }
# the load order files belong in /etc of the image (assemble.sh installs them from here); a package carries nothing outside /usr /lib
mkdir -p "$R/usr/share/patronus/kernel/modules.d"; cp -a "$R"/etc/modules.d/. "$R/usr/share/patronus/kernel/modules.d/"
[ ! -d "$R/etc/modules-boot.d" ] || { mkdir -p "$R/usr/share/patronus/kernel/modules-boot.d"; cp -a "$R"/etc/modules-boot.d/. "$R/usr/share/patronus/kernel/modules-boot.d/"; }
rm -rf "$R/etc"
tar xf "$STOCK_SYSUPGRADE" -O --wildcards '*/kernel' > "$R/usr/share/patronus/kernel/ax1800.fit"
[ "$(head -c4 "$R/usr/share/patronus/kernel/ax1800.fit" | od -An -tx1 | tr -d ' ')" = d00dfeed ] || { echo "kernel-tar: not a FIT"; exit 1; }
printf 'kernel=usr/share/patronus/kernel/ax1800.fit\nkver=%s\nchanges=OpenWrt %s kernel, board modules, Patronus Wi-Fi modules\n' "$KV" "$KV" > "$R/usr/share/patronus/pkg/patronus-kernel-ax1800.meta"
echo "$KV" > "$W/kver"
( cd "$R" && find . -mindepth 1 | LC_ALL=C sort | tar --no-recursion --owner=0 --group=0 --numeric-owner --mtime=@0 -cf - -T - ) | xz -9e > "$OUT"
echo "kernel-tar: $OUT $(stat -c %s "$OUT") bytes, kernel $KV, $(cd "$R" && find lib/modules -type f | wc -l) module files"
