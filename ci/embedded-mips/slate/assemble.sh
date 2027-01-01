#!/bin/bash
# Assemble the Patronus root squashfs + an OpenWrt-format sysupgrade tar for the GL-AR750S (packaging only, no compiling).
# usage: assemble.sh <pack-dir> <tag>
#   <pack-dir> = pack.sh output: rootfs.tar, patronus-cli (multi-call: also the web UI), libatomic.so.1, openrc.tar
# Inputs (environment; everything per-unit or secret stays outside the repo):
#   STOCK_ROOT        unpacked root of the stock OpenWrt 25.12.6 ath79/nand image (kmods for 6.12.112, Wi-Fi firmware, swconfig)
#   STOCK_SYSUPGRADE  the stock OpenWrt sysupgrade image of the profile ($HW_STOCK_SYSUPGRADE; its kernel + CONTROL are reused)
#   HW_PROFILE        optional: another device profile (profiles/hw/*.toml, docs/hardware-support.md); default the GL-AR750S
#   RECOVERY_ROOT     stock root squashfs embedded as the guard's way back (usually the unit's own ubi0_0 dump)
#   RECOVERY_CFG      optional: OpenWrt sysupgrade -b tarball restored when the guard reverts
#   ACCOUNTS_DIR      optional dir of package-managed login accounts <user>/{passwd,shadow,group,member-of,authorized_keys} (see ../../embedded-common/accounts-sync)
#   UNIT_DIR          per-unit private files: shadow-root, authorized_keys, dropbear_*_host_key, wpa_supplicant.conf,
#                     unit.conf (see overlay/etc/patronus/unit.conf.example), hostapd/*.conf (see ap5.conf.example)
#   OUT_DIR           where <tag>/root.squashfs and the sysupgrade tar go
#   SOURCE_REV        optional: recorded in /etc/patronus-release
#   Init system, exactly one (both variants are first-class; busybox only provides applets):
#   OPENRC_TREE       tar of the cross-built OpenRC (stage-openrc.sh: /out/pack/openrc.tar) -> the OpenRC variant:
#                     overlay-openrc/ on top, openrc-init as PID 1 after /usr/sbin/patronus-init's early boot
#   SYSTEMD_TREE      tar of the cross-built systemd install (stage-systemd.sh + sdsize.sh) -> the systemd variant:
#                     overlay-systemd/ on top, systemd as PID 1 after the same early boot
#   SYSTEMD_LIBS      with SYSTEMD_TREE: extra runtime libraries it needs (libucontext.so.1)
#   EXTRA_KMOD_ROOTS  optional, space-separated: unpacked OpenWrt roots of OTHER kernels of the same release/target (e.g. the
#                     ci/embedded-openwrt rebuild at a newer LTS patch); their lib/modules/<kver> are added so the root boots on
#                     the stock kernel AND those (a NOR kernel change is not atomic with the root: docs/embedded-routers.md 6e)
#   KERNEL_IMAGES     optional, space-separated uImages (each one's modules must be in the root) shipped in /usr/share/patronus/kernel
#                     with SHA256SUMS: the only kernels `patronus-flash kernel` installs from this root (NAND tier only)
#   RELEASE_SIGNING_KEY  armoured secret release key (CI secret; per-unit builds: the escrow copy, fed in through stdin, never on a
#                     command line). patronus.sha256 (kernel + root + patronus-release hashes) is signed and the signature goes into the fwtool
#                     metadata (`patronus_sig`), where patronus-flash verifies it with the key built into the running firmware (gpgv + the
#                     keyring in /usr/share/openpgp-keys); it must verify against keys/release-signing.asc or the build fails. Without the
#                     key the build FAILS (ALLOW_UNSIGNED=1: a test build that no Patronus box installs; the NOR budget job uses it when the
#                     CI secret is absent).
#   NOR_PROFILE=1     the 16 MiB NOR-only tier: no embedded OpenWrt recovery root (the NOR layout keeps stock OpenWrt
#                     out of the root image) and no NAND-only pieces; see nor-budget.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
PROFILE=${HW_PROFILE:-$HERE/../../../profiles/hw/ath79-gl-ar750s.toml}   # every device-specific value comes from the profile
eval "$(python3 "$HERE/../../hw-profile/hwprofile.py" env "$PROFILE")" || { echo "assemble.sh: cannot read profile $PROFILE"; exit 2; }
B=$(readlink -f "$1"); TAG=$2
if [ -n "${OPENRC_TREE:-}" ] && [ -n "${SYSTEMD_TREE:-}" ]; then echo "assemble.sh: set OPENRC_TREE or SYSTEMD_TREE, not both"; exit 2; fi
if [ -z "${OPENRC_TREE:-}${SYSTEMD_TREE:-}" ]; then echo "assemble.sh: set OPENRC_TREE (OpenRC variant) or SYSTEMD_TREE (systemd variant)"; exit 2; fi
# The systemd variant does not fit the 16 MiB NOR flash and is not built for it (numbers: docs/embedded-routers.md 6k): kernel 3008 + systemd root
# ~12.9 MiB + settings 1024 KiB is ~1.2 MiB over the 16000 KiB firmware partition, with the ETPhoneHome rule and the Wi-Fi/web tier in. Refuse
# loudly instead of producing an image that cannot be written. NOR_SYSTEMD_MEASURE=1 (nor-ci.sh, qemu-bundle.sh) builds it anyway to MEASURE or
# to test in QEMU; such a root is never flashed (nor-budget.sh says OVER).
if [ -n "${NOR_PROFILE:-}" ] && [ -n "${SYSTEMD_TREE:-}" ] && [ "${NOR_SYSTEMD_MEASURE:-}" != 1 ]; then
  echo "assemble.sh: REFUSED: there is no systemd image for the 16 MiB NOR (GL-AR750S NOR-only). Measured on 2026-12-24 the systemd root is 13184 KiB against 11968 KiB"
  echo "             available (16000 firmware - 3008 kernel - 1024 settings), 1216 KiB too big before the 192 KiB margin. Use the OpenRC variant on NOR; systemd is"
  echo "             offered on the NAND image of the same board (nor-nand). See docs/embedded-routers.md 6k."
  exit 3
fi
for v in STOCK_ROOT STOCK_SYSUPGRADE UNIT_DIR OUT_DIR ${NOR_PROFILE:+} $([ -n "${NOR_PROFILE:-}" ] || echo RECOVERY_ROOT); do [ -n "${!v:-}" ] || { echo "assemble.sh: $v is not set"; exit 2; }; done
OUTD=$OUT_DIR/$TAG; mkdir -p "$OUTD"; chmod 700 "$OUTD"
R=$(mktemp -d "${TMPDIR:-/tmp}/slate-rootfs.XXXX"); trap 'chmod -R u+w "$R"; rm -rf "$R"' EXIT
tar xf "$B/rootfs.tar" -C "$R" --exclude='./dev/*' 2>/dev/null || tar xf "$B/rootfs.tar" -C "$R"
chmod -R u+rwX "$R"
# drop build-only junk
rm -f "$R"/etc/hostapd/hostapd.* "$R"/etc/wpa_supplicant/*.conf
rm -rf "$R"/usr/include "$R"/usr/share/{man,doc,info,gtk-doc,locale} "$R"/var/db/pkg "$R"/var/cache "$R"/usr/lib/pkgconfig "$R"/etc/portage
find "$R" -name '*.a' -delete
rm -f "$R"/etc/init.d/busybox-* "$R"/etc/conf.d/busybox-*   # USE=syslog's scripts: the image runs patronus-syslogd/-klogd
rm -f "$R"/usr/lib/libgmpxx.so* "$R"/usr/lib/*.o
# util-linux/iproute2 tools the router never runs (busybox covers mount/umount/unshare/nsenter)
while read -r f; do [ -n "$f" ] && rm -rf "$R"/$f; done < "$HERE/prune.txt"
# NOR-only tier: no NAND and no UBI (early/patronus-flash take the UBI paths only when /dev/ubi0 exists), so the mtd-utils UBI/NAND tools are dead weight in the 16 MiB budget
[ -z "${NOR_PROFILE:-}" ] || while read -r f; do [ -n "$f" ] && rm -rf "$R"/$f; done < "$HERE/prune-nor.txt"
# time zones (System > General on the router role takes a zoneinfo name): the build host's zoneinfo database, only the regions in ZONEINFO_DIRS
# (about 100 KiB in the squashfs; hard links are kept). ZONEINFO_SRC = where it is, ZONEINFO=0 = a root without time zones (the page then says so)
if [ "${ZONEINFO:-1}" != 0 ]; then ZI=${ZONEINFO_SRC:-/usr/share/zoneinfo}
  [ -d "$ZI/Europe" ] || { echo "assemble.sh: no zoneinfo database at $ZI (set ZONEINFO_SRC, or ZONEINFO=0 to build without time zones)"; exit 2; }
  mkdir -p "$R/usr/share/zoneinfo"; for z in ${ZONEINFO_DIRS:-Africa America Antarctica Asia Atlantic Australia Europe Indian Pacific Etc UTC GMT}; do [ -e "$ZI/$z" ] && cp -a "$ZI/$z" "$R/usr/share/zoneinfo/"; done
fi
# musl loader where every binary expects it
[ -e "$R/lib/$HW_ARCH_MUSL_LDSO" ] || ln -sf ../usr/lib/libc.so "$R/lib/$HW_ARCH_MUSL_LDSO"
mkdir -p "$R"/{proc,sys,dev,tmp,run,data,mnt,root/.ssh,var/log,var/lib/patronus,var/lib/misc,var/lib/dhcpcd,etc/dropbear,usr/lib/openwrt,usr/share/patronus-recovery,etc/patronus/tls,etc/hostapd,etc/wpa_supplicant}
install -m755 "$B/patronus-cli" "$R/usr/bin/patronus-cli"
ln -sf patronus-cli "$R/usr/bin/patronus"
# multi-call build (default): patronus-web is the same binary under another name; a separate build is still accepted
if [ -f "$B/patronus-web" ]; then install -m755 "$B/patronus-web" "$R/usr/bin/patronus-web"; else ln -sf patronus-cli "$R/usr/bin/patronus-web"; fi
install -m644 "$B/libatomic.so.1" "$R/usr/lib/libatomic.so.1"
# OpenWrt pieces for this exact kernel: kmods, their load order, Wi-Fi firmware + regdb, swconfig (+libs)
S=$STOCK_ROOT; KV=$(ls "$S/lib/modules")
if [ -n "${NOR_PROFILE:-}" ]; then   # the 16 MiB NOR tier has no package updater (docs 14.6): modules straight from the stock root
  cp -a "$S/lib/modules" "$R/lib/"; mkdir -p "$R/etc/modules.d"; cp -a "$S"/etc/modules.d/. "$R/etc/modules.d/"
else
  # NAND tier: kernel, modules and the packages the updater keeps current come from the board's binhost lane (mips-ar750s): pkg-lane.py takes the
  # signed lane (home binhost, then the GitHub mirror), unpacks the closure of the world list into the root and writes /etc/patronus/pkg/world,
  # base-installed and contents/ from it, so image and lane agree on versions and ABI. The uImage goes to the sysupgrade tar's kernel (not into the
  # root). If the lane cannot be reached the build uses the lists stored in the repository (lane-lists/) and the stored kernel tar, and says so; without stored lists it STOPS: no image ships the updater without a world list.
  LANE_UIMAGE=$(mktemp "${TMPDIR:-/tmp}/ar750s-uimage.XXXXXX")
  python3 -I "$HERE/../../embedded-common/pkg-lane.py" install --root "$R" --lane mips-ar750s --chost mips-unknown-linux-musl --key "$HERE/../../../keys/ctg-binhost.asc" \
    --provided dev-libs/libnl --world "sys-kernel/patronus-kernel-ar750s net-wireless/hostapd" --cache "${LANE_CACHE:-$OUT_DIR/.lane-cache}" \
    --lists-dir "$HERE/lane-lists" --fallback-tar "sys-kernel/patronus-kernel-ar750s=https://git.canutethegreat.com/api/packages/CanuteTheGreat/generic/patronus-kernel-ar750s/{ver}/patronus-kernel-ar750s-{ver}.tar.xz" \
    --extract-out "usr/share/patronus/kernel/ar750s.uImage=$LANE_UIMAGE" || { echo "assemble.sh: the lane mips-ar750s could not be used: no image without it"; exit 1; }
  mkdir -p "$R/etc/modules.d"; cp -a "$R"/usr/share/patronus/kernel/modules.d/. "$R/etc/modules.d/"; rm -rf "$R/usr/share/patronus/kernel/modules.d"
  rmdir "$R/usr/share/patronus/kernel" 2>/dev/null || true   # the kernel package left only its uImage (taken out above) and modules.d: no shipped-kernels dir (the kernel is updated by package, check-rootfs wants SHA256SUMS for any kernel shipped in the root)
  [ -n "$(ls "$R/lib/modules")" ] || { echo "assemble.sh: the lane's kernel package has no modules"; exit 1; }
  . "$HERE/../../buildinfo.sh"   # commit time -> the version of the program package
  if PV=$(bash "$HERE/../../embedded-common/router-payload.sh" version 2>/dev/null); then bash "$HERE/../../embedded-common/router-payload.sh" lists "$R" "$PV"; else echo "assemble.sh: NOTE: no commit time for this source: the program is not recorded as a package (no update of it through the lane)"; fi
fi
cp -a "$S/lib/firmware" "$R/lib/"
# 5 GHz radio driver (wifi5.pin): OpenWrt's kmod-ath10k + linux-firmware QCA9887 firmware instead of the stock root's ath10k-ct
eval "$(grep -E '^WIFI5_[A-Z0-9_]+=' "$HERE/wifi5.pin")"
WIFI5_DRIVER=${WIFI5_DRIVER_OVERRIDE:-$WIFI5_DRIVER}
case "$WIFI5_DRIVER" in
upstream)
  WT=${WIFI5_TAR:-$TMPDIR/wifi5-kmods.tar}
  [ -f "$WT" ] || curl -fsSL -o "$WT" "$WIFI5_TAR_URL" || { echo "assemble.sh: cannot fetch $WIFI5_TAR_URL"; exit 1; }
  echo "$WIFI5_TAR_SHA256  $WT" | sha256sum -c - >/dev/null || { echo "assemble.sh: $WT does not match wifi5.pin"; exit 1; }
  tar tf "$WT" | grep -x "./lib/modules/$KV/ath10k_core.ko" >/dev/null || { echo "assemble.sh: wifi5 tar has no ath10k for kernel $KV"; exit 1; }
  rm -f "$R/lib/modules/$KV/ath10k_core.ko" "$R/lib/modules/$KV/ath10k_pci.ko" "$R"/etc/modules.d/*ath10k*
  # the ct firmware stays only when another kernel of this root still brings its own (ct) driver
  [ -n "${EXTRA_KMOD_ROOTS:-}" ] || rm -f "$R"/lib/firmware/ath10k/QCA9887/hw1.0/firmware-2.bin "$R"/lib/firmware/ath10k/QCA9887/hw1.0/ct-firmware-*.bin
  tar xf "$WT" -C "$R" --no-same-owner
  echo "assemble.sh: 5 GHz driver = upstream ath10k + firmware-5.bin (wifi5.pin)" ;;
ct) echo "assemble.sh: 5 GHz driver = stock ath10k-ct" ;;
*) echo "assemble.sh: WIFI5_DRIVER=$WIFI5_DRIVER is not upstream|ct"; exit 2 ;;
esac
# modules of the other kernels this root must boot on (the NOR kernel is changed separately from the root: both directions)
for X in ${EXTRA_KMOD_ROOTS:-}; do
  for d in "$X"/lib/modules/*; do [ -d "$d" ] || continue; k=${d##*/}; [ -e "$R/lib/modules/$k" ] && continue
    cp -a "$d" "$R/lib/modules/"; echo "assemble.sh: + modules for kernel $k"; done
  for f in "$X"/etc/modules.d/*; do [ -e "$R/etc/modules.d/${f##*/}" ] || cp -a "$f" "$R/etc/modules.d/"; done
done
KERNELS=
for d in "$R"/lib/modules/*; do k=${d##*/}
  { /sbin/depmod -b "$R" "$k" || depmod -b "$R" "$k"; } 2>/dev/null || true
  [ -s "$R/lib/modules/$k/modules.dep" ] || { echo "depmod failed for $k"; exit 1; }; KERNELS="$KERNELS $k"; done
KERNELS=${KERNELS# }
for f in services protocols; do [ -e "$R/etc/$f" ] || cp "$S/etc/$f" "$R/etc/$f"; done   # busybox wget/nc resolve service names (p4: wget: bad port 'http')
cp -a "$S/sbin/swconfig" "$S/usr/lib/libnl-tiny.so.1" "$S"/lib/libuci.so.* "$S"/lib/libubox.so.* "$S/lib/libgcc_s.so.1" "$R/usr/lib/openwrt/"
# the safety net's payload: stock OpenWrt root + the unit's config backup (not on the NOR tier: see NOR_PROFILE)
if [ -z "${NOR_PROFILE:-}" ]; then
  cp "$RECOVERY_ROOT" "$R/usr/share/patronus-recovery/openwrt-root.squashfs"
  if [ -n "${RECOVERY_CFG:-}" ]; then cp "$RECOVERY_CFG" "$R/usr/share/patronus-recovery/sysupgrade.tgz"; fi
  # the recovery root's own kernel (the stock one): `patronus-flash openwrt` puts it back when the NOR kernel was moved on
  tar xf "$STOCK_SYSUPGRADE" -O --wildcards '*/kernel' > "$R/usr/share/patronus-recovery/openwrt-kernel.bin"
  # kernels this root may install into NOR (patronus-flash kernel): shipped here so the root anchors which images are allowed
  if [ -n "${KERNEL_IMAGES:-}" ]; then mkdir -p "$R/usr/share/patronus/kernel"
    # (dd, not tail|head: under pipefail head's early exit kills tail with SIGPIPE and ends the script silently)
    for k in $KERNEL_IMAGES; do n=$(dd if="$k" bs=1 skip=32 count=32 2>/dev/null | tr -d '\000'); kv=${n##*Linux-}
      [ -n "$kv" ] && [ "$kv" != "$n" ] || { echo "assemble.sh: $k is not an OpenWrt uImage"; exit 1; }
      install -m644 "$k" "$R/usr/share/patronus/kernel/$kv.uImage"; done
    (cd "$R/usr/share/patronus/kernel" && sha256sum *.uImage > SHA256SUMS)
  fi
fi
# overlay (early boot, board glue, guard, flash tool, Patronus config); examples stay out of the image
cp -a "$HERE"/overlay/. "$R/"; rm -f "$R"/etc/patronus/*.example
ln -sf /usr/sbin/patronus-init "$R/sbin/init"
# release signing key: gpgv keyring (binary) for patronus-flash's image check + the armoured copy (same file as keys/release-signing.asc)
REPO=$(cd "$HERE/../../.." && pwd); mkdir -p "$R/usr/share/openpgp-keys"
install -m644 "$REPO/keys/release-signing.asc" "$R/usr/share/openpgp-keys/errantsolutions.asc"
gpg --batch --quiet --dearmor < "$REPO/keys/release-signing.asc" > "$R/usr/share/openpgp-keys/errantsolutions.gpg"; chmod 644 "$R/usr/share/openpgp-keys/errantsolutions.gpg"
# NOR tier: gpgv (1.4 MiB static, +576 KiB of the 16 MiB NOR root, measured in docs 6i) does not fit the budget: the root ships without it and
# patronus-flash refuses every image there (fwcheck.sh: "gpgv is missing"). The keyring and the checker stay (12 KiB) for the day a smaller verifier lands.
if [ -n "${NOR_PROFILE:-}" ]; then
  rm -f "$R/usr/bin/gpgv" "$R/bin/gpgv"
  : > "$R/etc/patronus/nor-only"
fi
# ETPhoneHome router client (every variant, NAND and NOR): the pinned release package (etph.pin), sha256-verified, only the
# client binary is taken (the OpenWrt netifd/uci/hotplug glue of the .ipk does not apply here: patronus-etph + etph-run replace it).
# Config/enrolment: /etc/etph on the patronus_data overlay. ETPH_IPK= overrides the download (offline builds; still verified).
. "$HERE/etph.pin"
E=${ETPH_IPK_FILE:-$(sh "$HERE/fetch-etph.sh" "${ETPH_CACHE:-$OUT_DIR/.etph-cache}")}
echo "$ETPH_SHA256  $E" | sha256sum -c - >/dev/null || { echo "assemble.sh: $E is not the pinned ETPhoneHome $ETPH_VERSION"; exit 1; }
EX=$(mktemp -d "${TMPDIR:-/tmp}/etph-ipk.XXXX"); tar xzf "$E" -C "$EX" ./data.tar.gz 2>/dev/null || tar xzf "$E" -C "$EX" data.tar.gz
tar xzf "$EX/data.tar.gz" -C "$R" ./usr/sbin/etphonehome 2>/dev/null || tar xzf "$EX/data.tar.gz" -C "$R" usr/sbin/etphonehome; rm -rf "$EX"
chmod 755 "$R/usr/sbin/etphonehome"; mkdir -p "$R/etc/etph"; chmod 700 "$R/etc/etph"
# web login of system users through PAM (service patronus): local accounts only, pam_unix against /etc/shadow
mkdir -p "$R/etc/pam.d"
printf '#%%PAM-1.0\n# Patronus web UI login (embedded tier): system users in /etc/passwd + /etc/shadow\nauth     required pam_unix.so\naccount  required pam_unix.so\n' > "$R/etc/pam.d/patronus"
printf '#%%PAM-1.0\nauth     required pam_deny.so\naccount  required pam_deny.so\npassword required pam_deny.so\nsession  required pam_deny.so\n' > "$R/etc/pam.d/other"
find "$R/lib/security" -name 'pam_*.so' ! -name pam_unix.so ! -name pam_deny.so ! -name pam_permit.so -delete 2>/dev/null; rm -rf "$R/lib/security/pam_filter"
rm -f "$R"/usr/lib/libpamc.so* "$R"/usr/lib/libpam_misc.so* "$R"/sbin/{faillock,pam_namespace_helper,pam_timestamp_check,pwhistory_helper,unix_update,mkhomedir_helper} "$R"/usr/lib/systemd/system/pam_namespace.service
GENTOO_FILES="$HERE/../../../gentoo/net-firewall/patronus/files"
if [ -n "${SYSTEMD_TREE:-}" ]; then
  # udev (no devtmpfs in this kernel; mdev does /dev), the journal message catalog, networkd/resolved leftovers,
  # headers and docs are not used by the router: kept out of the image (measured in docs/embedded-routers.md 6b)
  tar xf "$SYSTEMD_TREE" -C "$R" --exclude='./usr/lib/udev' --exclude='./usr/lib/systemd/catalog' --exclude='./usr/include' \
      --exclude='./usr/share/man' --exclude='./usr/share/doc' --exclude='./usr/share/locale' --exclude='./usr/lib/pkgconfig' \
      --exclude='./usr/share/pkgconfig' --exclude='./usr/lib/systemd/network' --exclude='./usr/share/zsh' --exclude='./usr/share/bash-completion' --exclude='./etc/X11' --exclude='./etc/xdg' --exclude='./etc/ssh' --exclude='./usr/sbin/init' --exclude='./'
  # tools and libraries no unit or Patronus code path runs on the router (docs/embedded-routers.md 6c, NOR budget):
  # udev (no hotplug/devtmpfs here), libsystemd for clients (none links it), and the interactive/debug tools
  for f in usr/bin/udevadm usr/lib/libudev.so* usr/lib/libsystemd.so* usr/bin/busctl usr/bin/systemd-run usr/bin/systemd-analyze \
           usr/bin/systemd-cgtop usr/bin/systemd-cgls usr/bin/systemd-creds usr/bin/systemd-mount usr/bin/systemd-umount usr/bin/systemd-vpick \
           usr/bin/systemd-mstack usr/bin/storagectl usr/bin/varlinkctl usr/bin/systemd-socket-activate usr/bin/systemd-pty-forward \
           usr/bin/systemd-delta usr/bin/systemd-id128 usr/bin/systemd-cat usr/bin/systemd-stdio-bridge usr/bin/systemd-inhibit \
           usr/bin/systemd-path usr/bin/systemd-detect-virt usr/bin/systemd-confext usr/bin/systemd-sysext usr/bin/systemd-dissect \
           usr/bin/systemd-repart usr/bin/bootctl usr/bin/kernel-install usr/bin/systemd-cryptenroll usr/bin/systemd-keyutil \
           usr/lib/systemd/systemd-socket-proxyd usr/lib/systemd/systemd-ssh-issue usr/lib/systemd/systemd-storage-fs \
           usr/lib/systemd/systemd-network-generator usr/lib/systemd/systemd-sleep usr/lib/systemd/systemd-report \
           usr/lib/systemd/systemd-udevd usr/lib/systemd/systemd-bsod usr/lib/systemd/systemd-pcrextend usr/lib/systemd/systemd-pcrlock \
           usr/bin/run0 usr/bin/systemd-ac-power usr/bin/systemd-mute-console usr/lib/systemd/systemd-report-* usr/lib/systemd/systemd-battery-check \
           usr/lib/systemd/systemd-clonesetup usr/lib/systemd/systemd-ssh-proxy usr/lib/systemd/systemd-growfs usr/lib/systemd/systemd-makefs \
           usr/sbin/mount.mstack usr/sbin/mount.storage; do
    rm -f "$R"/$f; done
  for l in ${SYSTEMD_LIBS:-}; do install -m755 "$l" "$R/usr/lib/"; done
  cp -a "$HERE"/overlay-systemd/. "$R/"
  # Patronus' own template units (the Gentoo ebuild's): `patronus apply` starts per-instance daemons through them on
  # systemd (patronus-dhcpc@wl24-sta etc.); without them the WAN DHCP client never started (sd3 on the real unit)
  install -m644 "$GENTOO_FILES"/*@.service "$R/usr/lib/systemd/system/"
  for t in mount umount; do [ -e "$R/usr/bin/$t" ] || ln -sf /bin/$t "$R/usr/bin/$t"; done   # systemd runs /usr/bin/mount for .mount units
  echo "INIT=systemd" > "$R/etc/patronus-init"
else
  # OpenRC: openrc-init is PID 1; the stock scripts for mounts/devices/consoles are replaced by the early boot
  # (no fstab, no devtmpfs, read-only squashfs root), so only the shutdown runlevel's scripts are kept
  tar xf "$OPENRC_TREE" -C "$R" --exclude='./usr/share/man' --exclude='./usr/share/doc' --exclude='./usr/include' --exclude='./usr/lib/pkgconfig' --exclude='./sbin/init' --exclude='./'
  # kept from the package set: dnsmasq/hostapd/nftables (Patronus drives them with rc-service)
  for f in "$R"/etc/init.d/*; do case "${f##*/}" in functions.sh|killprocs|mount-ro|savecache|dnsmasq|hostapd|nftables) ;; *) rm -f "$f";; esac; done
  rm -rf "$R"/etc/runlevels/{sysinit,boot,default,nonetwork} "$R"/etc/conf.d/{agetty,consolefont,devfs,dmesg,fsck,hostname,hwclock,keymaps,localmount,modules,netmount,swap,termencoding,bootmisc,seedrng,net-online} \
         "$R"/etc/{csh.env,logrotate.d,sysctl.d,environment.d} "$R"/usr/share/openrc/support
  cp -a "$HERE"/overlay-openrc/. "$R/"
  # Patronus' own multiplexed scripts (the Gentoo ebuild's): `patronus apply` starts per-instance daemons through
  # them on OpenRC (patronus-dhcpc.wl24-sta etc.), the same set as the systemd variant's template units
  for t in "$GENTOO_FILES"/*@.service; do n=$(basename "$t" @.service); [ -f "$GENTOO_FILES/$n.initd" ] && install -m755 "$GENTOO_FILES/$n.initd" "$R/etc/init.d/$n"; done
  mkdir -p "$R"/etc/runlevels/{sysinit,boot,default,shutdown}
  for s in patronus-syslogd patronus-klogd patronus-board patronus-etph patronus-wifi-follow dropbear patronus-ntpd patronus-apply patronus-applyd patronus-web; do
    [ -x "$R/etc/init.d/$s" ] || { echo "missing OpenRC service $s"; exit 1; }; ln -sf /etc/init.d/$s "$R/etc/runlevels/default/$s"; done
  : > "$R/etc/fstab"
  echo "INIT=openrc" > "$R/etc/patronus-init"
fi
LOG_INIT=openrc; [ -z "${SYSTEMD_TREE:-}" ] || LOG_INIT=systemd
sh "$HERE/../../embedded-common/install-boot-logs" "$R" "$LOG_INIT"
sh "$HERE/../../embedded-common/install-health" "$R" "$LOG_INIT"
sh "$HERE/../../embedded-common/install-update" "$R" "$LOG_INIT"
# package updates: not on the 16 MiB NOR tier (no gpgv, no room for a layer: docs 14.6)
[ -n "${NOR_PROFILE:-}" ] || sh "$HERE/../../embedded-common/install-pkg" "$R" ar750s mips-unknown-linux-musl mips-ar750s
sh "$HERE/../../embedded-common/install-motd" "$R" "$LOG_INIT"
sh "$HERE/../../embedded-common/install-rustinion" "$R" "$LOG_INIT"
# busybox applet links for every applet the image has no real tool for (ash runs what PATH finds:
# the busybox build has FEATURE_PREFER_APPLETS off, see busybox.portage-env)
while read -r a; do
  [ -n "$a" ] || continue
  for d in bin sbin usr/bin usr/sbin; do if [ -e "$R/$d/$a" ] || [ -L "$R/$d/$a" ]; then continue 2; fi; done
  ln -sf /bin/busybox "$R/bin/$a"; done < "$HERE/busybox-applets.txt"
# accounts + per-unit secrets
grep -q '^root:' "$R/etc/passwd" 2>/dev/null || echo 'root:x:0:0:root:/root:/bin/sh' >> "$R/etc/passwd"
sed -i 's#^root:[^:]*:0:0:.*#root:x:0:0:root:/root:/bin/sh#' "$R/etc/passwd"   # Gentoo ships root:!:...:/bin/bash; dropbear rejects a missing shell
# the groups busybox's mdev.conf and OpenRC's checkpath name (Gentoo's standard gids): without them every device node and several services print
# "unknown user/group" at boot (the QEMU gate's console showed 20 such lines); a group or gid that already exists is left alone
for g in tty:5 disk:6 lp:7 kmem:9 floppy:11 uucp:14 audio:18 cdrom:19 dialout:20 tape:26 video:27 usb:85 input:97; do n=${g%%:*}; i=${g##*:}
  grep -q "^$n:" "$R/etc/group" || awk -F: -v g=$i '$3==g {f=1} END {exit !f}' "$R/etc/group" || echo "$n:x:$i:" >> "$R/etc/group"; done
for u in 'nobody:x:65534:65534:nobody:/:/bin/false' 'dnsmasq:x:453:453:dnsmasq:/:/bin/false'; do grep -q "^${u%%:*}:" "$R/etc/passwd" || echo "$u" >> "$R/etc/passwd"; done
for g in 'root:x:0:' 'nobody:x:65534:' 'dnsmasq:x:453:' 'patronus:x:900:'; do grep -q "^${g%%:*}:" "$R/etc/group" 2>/dev/null || echo "$g" >> "$R/etc/group"; done
U=$UNIT_DIR
{ cat "$U/shadow-root"; grep -v '^root:' "$R/etc/shadow" 2>/dev/null || true; } > "$R/etc/shadow.new"; mv "$R/etc/shadow.new" "$R/etc/shadow"; chmod 600 "$R/etc/shadow"
install -m600 "$U/authorized_keys" "$R/root/.ssh/authorized_keys"; chmod 700 "$R/root/.ssh"
# package-managed login accounts (ACCOUNTS_DIR, e.g. the owner's from the private overlay): reconciled into the live /etc at every boot
install -m755 "$HERE/../../embedded-common/accounts-sync" "$R/usr/libexec/patronus/accounts-sync"
if [ -n "${ACCOUNTS_DIR:-}" ]; then
  [ -d "$ACCOUNTS_DIR" ] || { echo "assemble.sh: ACCOUNTS_DIR $ACCOUNTS_DIR is not a directory"; exit 2; }
  mkdir -p "$R/usr/share/patronus"; rm -rf "$R/usr/share/patronus/accounts.d"; cp -a "$ACCOUNTS_DIR" "$R/usr/share/patronus/accounts.d"
  chmod -R go-rwx "$R/usr/share/patronus/accounts.d"; chmod 755 "$R/usr/share/patronus"
fi
install -m600 "$U"/dropbear_*_host_key "$R/etc/dropbear/"
install -m600 "$U/wpa_supplicant.conf" "$R/etc/wpa_supplicant/wpa_supplicant.conf"
if [ -f "$U/unit.conf" ]; then install -m644 "$U/unit.conf" "$R/etc/patronus/unit.conf"; fi
for c in "$U"/hostapd/*.conf; do if [ -f "$c" ]; then install -m600 "$c" "$R/etc/hostapd/"; fi; done
# per-unit name (private unit data), else the hw profile default. unit.conf is optional (the NOR budget job's throwaway
# unit has none): under `set -euo pipefail` a sed on a missing file would end the script silently.
UNIT_HOSTNAME=
if [ -f "$U/unit.conf" ]; then UNIT_HOSTNAME=$(sed -n 's/^UNIT_HOSTNAME=\([A-Za-z0-9.-]*\).*/\1/p' "$U/unit.conf" | head -n1); fi
echo "${UNIT_HOSTNAME:-$HW_DEVICE_HOSTNAME}" > "$R/etc/hostname"; printf '127.0.0.1 localhost\n' > "$R/etc/hosts"
ln -sf /tmp/resolv.conf.auto "$R/etc/resolv.conf"
ln -sf /proc/self/mounts "$R/etc/mtab"   # df/mount -o remount need it
rm -rf "$R/var/run"; ln -s ../run "$R/var/run"   # FHS; the systemd variant's dnsmasq.service writes /var/run/dnsmasq.pid
. "$HERE/../../buildinfo.sh"
cat > "$R/etc/patronus-release" <<EOF
$(PB_ROOT=$HERE/../../.. pb_release_lines "$HERE/../../..")
PATRONUS_TIER=embedded
$([ -z "${NOR_PROFILE:-}" ] || echo ROOT_PROFILE=nor)
ETPH=$ETPH_VERSION
BOARD=$HW_DEVICE_OPENWRT_BOARD
BUILD=$TAG
WIFI5_DRIVER=$WIFI5_DRIVER
SOURCE=patronus ${SOURCE_REV:-unknown}
KERNEL=$HW_KERNEL_LABEL $KV (stock)
KERNELS=$KERNELS
EOF
chmod 755 "$R"; chmod 1777 "$R/tmp"
# non-loadable junk in the prebuilt ELF files: MIPS `.pdr` procedure tables (320 KiB in etphonehome alone), `.mdebug`, `.comment`.
# Only files that carry one are rewritten, and only non-loadable sections are removed.
OBJCOPY=$(command -v mips-unknown-linux-musl-objcopy || command -v objcopy || true)
READELF=$(command -v mips-unknown-linux-musl-readelf || command -v readelf || true)
if [ -n "$OBJCOPY" ] && [ -n "$READELF" ]; then
  while IFS= read -r f; do
    [ "$(head -c4 "$f" | od -An -c | tr -d ' ')" = '177ELF' ] || continue
    secs=$("$READELF" -SW "$f" 2>/dev/null) || continue
    case "$secs" in *' .pdr '*|*' .mdebug.abi32 '*) "$OBJCOPY" -R .pdr -R .mdebug.abi32 -R .comment "$f" ;; esac
  done < <(find "$R" -type f -size +8k \( -perm -u+x -o -name '*.so*' \))
fi
REQUIRED_KERNELS="$KV ${REQUIRED_KERNELS:-}" "$HERE/check-rootfs.sh" "$R"
P=(-p "/dev/console c 600 0 0 5 1" -p "/dev/null c 666 0 0 1 3" -p "/dev/ttyS0 c 600 0 0 4 64")
# NOR tier: 1 MiB xz blocks (5.5 % smaller than 256 KiB, measured: what makes the systemd variant fit 16 MiB NOR; a few MB
# more page-cache decompression buffers); NAND tier: 256 KiB like OpenWrt
SQ_BLOCK=${SQ_BLOCK:-$([ -n "${NOR_PROFILE:-}" ] && echo 1M || echo 256K)}
mksquashfs "$R" "$OUTD/root.squashfs" -comp xz -b $SQ_BLOCK -noappend -no-xattrs -all-root -quiet "${P[@]}"
# OpenWrt sysupgrade-tar: stock kernel (identical bytes to what is in NOR) + our root, then fwtool metadata
W=$(mktemp -d); D=$W/$HW_SYSUPGRADE_DIR; mkdir -p "$D"
tar xf "$STOCK_SYSUPGRADE" -C "$W" --wildcards '*/kernel' '*/CONTROL'
[ -z "${LANE_UIMAGE:-}" ] || { cp "$LANE_UIMAGE" "$D/kernel"; rm -f "$LANE_UIMAGE"; }   # the lane's kernel package: the same uImage OpenWrt ships
[ "$(head -c4 "$D/kernel" | od -An -tx1 | tr -d ' \n')" = 27051956 ] || { echo "assemble.sh: the stock kernel is not an OpenWrt uImage (patronus-flash checks that)"; exit 1; }
cp "$OUTD/root.squashfs" "$D/root"; cp "$R/etc/patronus-release" "$D/patronus-release"
(cd "$D" && sha256sum kernel root patronus-release > patronus.sha256)
# release signature of patronus.sha256 (it binds kernel, root and the release record): carried in the fwtool metadata, so the tar keeps
# exactly the members OpenWrt's sysupgrade knows and OpenWrt ignores the extra JSON key
SIG=$W/patronus.sha256.sig; SIGARGS=()
if [ -n "${RELEASE_SIGNING_KEY:-}" ]; then
  GH=$(mktemp -d "${TMPDIR:-/tmp}/relsign.XXXX"); chmod 700 "$GH"
  printf '%s\n' "$RELEASE_SIGNING_KEY" | gpg --homedir "$GH" --batch --quiet --import 2>/dev/null
  gpg --homedir "$GH" --batch --quiet --pinentry-mode loopback --passphrase '' --detach-sign -o "$SIG" "$D/patronus.sha256" \
    || { rm -rf "$GH"; echo "assemble.sh: signing patronus.sha256 failed (RELEASE_SIGNING_KEY unusable)"; exit 1; }
  gpgconf --homedir "$GH" --kill all >/dev/null 2>&1 || true; rm -rf "$GH"
  # must verify with the keyring that goes into the image (a foreign key would make every box refuse this image)
  GV=$(mktemp -d); GNUPGHOME=$GV gpgv --keyring "$R/usr/share/openpgp-keys/errantsolutions.gpg" "$SIG" "$D/patronus.sha256" 2>/dev/null \
    || { rm -rf "$GV"; echo "assemble.sh: the signature does not verify with keys/release-signing.asc (RELEASE_SIGNING_KEY is not the release key)"; exit 1; }
  rm -rf "$GV"; SIGARGS=(--sig "$SIG"); echo "release signature: patronus.sha256 signed"
elif [ "${ALLOW_UNSIGNED:-}" = 1 ]; then echo "assemble.sh: WARNING: unsigned test build (ALLOW_UNSIGNED=1): patronus-flash refuses to install it"
else echo "assemble.sh: RELEASE_SIGNING_KEY is not set: refusing to build an unsigned upgrade image (ALLOW_UNSIGNED=1 for a test build)"; exit 1; fi
(cd "$W" && tar cf "$OUTD/patronus-$TAG-$HW_BOARD_ID-sysupgrade.tar" --owner=0 --group=0 --sort=name "$HW_SYSUPGRADE_DIR")
"$HERE/fwmeta.py" add "$OUTD/patronus-$TAG-$HW_BOARD_ID-sysupgrade.tar" "$HW_DEVICE_OPENWRT_BOARD" --version "$TAG" "${SIGARGS[@]}"   # sysupgrade -T needs it
rm -rf "$W"
ls -l "$OUTD"; unsquashfs -s "$OUTD/root.squashfs" | grep -E 'Filesystem size|Compression|Block size'
