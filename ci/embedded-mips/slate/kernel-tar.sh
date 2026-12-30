#!/bin/sh
# kernel-tar.sh <out.tar.xz> [cache-dir]: the content of the lane package sys-kernel/patronus-kernel-ar750s (docs/embedded-routers.md 14.8, 14.10):
# the OpenWrt uImage of the board (byte for byte, it goes through nor-kernel's bootloader trial) and every module of that kernel (the stock
# root's lib/modules). The ebuild in gentoo-binhost (overlay-boards) fetches this tar by URL + sha256. Needs curl, tar, unsquashfs, xz.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd); SRC=$(cd "$HERE/../../.." && pwd)
OUT=$(readlink -f "${1:?usage: kernel-tar.sh <out.tar.xz> [cache]}"); C=${2:-./kernel-cache}; mkdir -p "$C"
eval "$(python3 "$SRC/ci/hw-profile/hwprofile.py" env "${HW_PROFILE:-$SRC/profiles/hw/ath79-gl-ar750s.toml}")"
su=$C/$HW_STOCK_SYSUPGRADE
if ! { [ -f "$su" ] && echo "$HW_OPENWRT_STOCK_SHA256  $su" | sha256sum -c - >/dev/null 2>&1; }; then
  curl -fsSL --retry 8 --retry-delay 10 -o "$su.part" "https://downloads.openwrt.org/releases/$HW_OPENWRT_RELEASE/targets/$HW_OPENWRT_TARGET/$HW_OPENWRT_SUBTARGET/$HW_STOCK_SYSUPGRADE"; mv "$su.part" "$su"
  echo "$HW_OPENWRT_STOCK_SHA256  $su" | sha256sum -c - >/dev/null || { rm -f "$su"; echo "kernel-tar: sha256 mismatch"; exit 1; }
fi
W=$(mktemp -d "${TMPDIR:-/tmp}/ktar.XXXXXX"); trap 'chmod -R u+w "$W" 2>/dev/null; rm -rf "$W"' EXIT
mkdir -p "$W/su" "$W/root/usr/share/patronus/kernel" "$W/root/usr/share/patronus/pkg" "$W/root/lib"
tar xf "$su" -C "$W/su" --wildcards '*/kernel' '*/root'
unsquashfs -q -no-xattrs -d "$W/stock" "$W"/su/*/root >/dev/null 2>&1 || true
KV=$(ls "$W/stock/lib/modules"); [ -n "$KV" ] || { echo "kernel-tar: no modules in the stock root"; exit 1; }
cp -a "$W/stock/lib/modules" "$W/root/lib/"
mkdir -p "$W/mods.d"; cp -a "$W"/stock/etc/modules.d/. "$W/mods.d/"
# the 5 GHz radio driver of the image (wifi5.pin, docs 6h): OpenWrt's own kmod-ath10k instead of the stock ath10k-ct
eval "$(grep -E '^WIFI5_[A-Z0-9_]+=' "$HERE/wifi5.pin")"
if [ "${WIFI5_DRIVER_OVERRIDE:-$WIFI5_DRIVER}" = upstream ]; then
  wt=$C/wifi5-kmods.tar
  { [ -f "$wt" ] && echo "$WIFI5_TAR_SHA256  $wt" | sha256sum -c - >/dev/null 2>&1; } || { curl -fsSL --retry 8 --retry-delay 10 -o "$wt" "$WIFI5_TAR_URL"; echo "$WIFI5_TAR_SHA256  $wt" | sha256sum -c - >/dev/null || { echo "kernel-tar: wifi5 tar differs from wifi5.pin"; exit 1; }; }
  rm -f "$W/root/lib/modules/$KV/ath10k_core.ko" "$W/root/lib/modules/$KV/ath10k_pci.ko" "$W"/mods.d/*ath10k*
  mkdir -p "$W/w5"; tar xf "$wt" -C "$W/w5" --no-same-owner
  cp -a "$W/w5/lib/modules/$KV/." "$W/root/lib/modules/$KV/"; [ ! -d "$W/w5/etc/modules.d" ] || cp -a "$W"/w5/etc/modules.d/. "$W/mods.d/"
fi
{ /sbin/depmod -b "$W/root" "$KV" || depmod -b "$W/root" "$KV"; } 2>/dev/null || true
[ -s "$W/root/lib/modules/$KV/modules.dep" ] || { echo "kernel-tar: depmod failed"; exit 1; }
mkdir -p "$W/root/usr/share/patronus/kernel/modules.d"; cp -a "$W"/mods.d/. "$W/root/usr/share/patronus/kernel/modules.d/"
cp "$W"/su/*/kernel "$W/root/usr/share/patronus/kernel/ar750s.uImage"
[ "$(head -c4 "$W/root/usr/share/patronus/kernel/ar750s.uImage" | od -An -tx1 | tr -d ' \n')" = 27051956 ] || { echo "kernel-tar: not an OpenWrt uImage"; exit 1; }
printf 'kernel=usr/share/patronus/kernel/ar750s.uImage\nkver=%s\nchanges=OpenWrt %s kernel and its modules\n' "$KV" "$KV" > "$W/root/usr/share/patronus/pkg/patronus-kernel-ar750s.meta"
( cd "$W/root" && find . -mindepth 1 | LC_ALL=C sort | tar --no-recursion --owner=0 --group=0 --numeric-owner --mtime=@0 -cf - -T - ) | xz -9e > "$OUT"
echo "kernel-tar: $OUT $(stat -c %s "$OUT") bytes, kernel $KV, $(cd "$W/root" && find lib/modules -type f | wc -l) module files"
