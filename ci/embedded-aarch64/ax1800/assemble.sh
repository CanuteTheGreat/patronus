#!/bin/bash
# Assemble the Patronus root squashfs + an OpenWrt-format sysupgrade tar for the GL.iNet GL-AX1800 (packaging only).
# usage: assemble.sh <pack-dir> <tag>
# Output in OUT_DIR/<tag>: root.squashfs, patronus-<tag>-glinet_gl-ax1800-sysupgrade.tar (upgrade from OpenWrt or Patronus),
#   -factory.ubi (U-Boot web recovery: the ONLY format GL's U-Boot takes besides GL's own .img), -factory.bin (the GL stock
#   firmware's web UI: factory.ubi + fwtool metadata, as OpenWrt ships it), sha256sums, sizes.txt.
#   <pack-dir> = pack.sh output: rootfs.tar (Alpine userland), openrc.tar, patronus-cli (multi-call: also the web UI)
# Inputs (environment; everything per-unit or secret stays outside the repo):
#   STOCK_ROOT        unpacked root of the stock OpenWrt 25.12.6 qualcommax/ipq60xx GL-AX1800 image (fetch-stock.sh): the
#                     kmods for its 6.12.112 kernel, the IPQ6018 Wi-Fi firmware, the ath11k board data
#   STOCK_SYSUPGRADE  that image's sysupgrade tar: its FIT kernel (kernel + the board's device tree) and CONTROL are reused
#   ACCOUNTS_DIR      optional dir of package-managed login accounts <user>/{passwd,shadow,group,member-of,authorized_keys} (see embedded-common/accounts-sync)
#   UNIT_DIR          per-unit private files: shadow-root, authorized_keys, dropbear_*_host_key, ap.env (ap.env.example)
#   OUT_DIR           where <tag>/root.squashfs and the sysupgrade tar go
#   SOURCE_REV        optional: recorded in /etc/patronus-release
#   Init system, exactly one (both variants are first-class; busybox only provides applets):
#   OPENRC_TREE       tar of OpenRC (stage-openrc.sh -> pack.sh: openrc.tar): openrc-init as PID 1 after patronus-init's early boot
#   SYSTEMD_TREE      tar of the systemd install (stage-systemd.sh: /out/systemd-root as a tar): systemd as PID 1, same early boot
#   RELEASE_SIGNING_KEY  armoured secret release key (CI secret; per-unit builds: the escrow copy). patronus.sha256 (kernel + root
#                     hashes) is signed and the signature goes into the fwtool metadata (`patronus_sig`), where patronus-flash and the
#                     boot-time installer verify it with the key built into the running firmware; every output file also gets a
#                     detached .asc. Without the key the build FAILS (ALLOW_UNSIGNED=1: a test build that no Patronus box installs).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
B=$(readlink -f "$1"); TAG=$2
# every device value comes from the hardware profile (board id, aliases, hostname, kernel label, NAND geometry)
PROFILE=${HW_PROFILE:-$HERE/../../../profiles/hw/qualcommax-gl-ax1800.toml}
eval "$(python3 "$HERE/../../hw-profile/hwprofile.py" env "$PROFILE")"
BOARD=$HW_DEVICE_OPENWRT_BOARD; BOARD_DIR=$HW_BOARD_ID
if [ -n "${OPENRC_TREE:-}" ] && [ -n "${SYSTEMD_TREE:-}" ]; then echo "assemble.sh: set OPENRC_TREE or SYSTEMD_TREE, not both"; exit 2; fi
if [ -z "${OPENRC_TREE:-}${SYSTEMD_TREE:-}" ]; then echo "assemble.sh: set OPENRC_TREE (OpenRC variant) or SYSTEMD_TREE (systemd variant)"; exit 2; fi
for v in STOCK_ROOT STOCK_SYSUPGRADE UNIT_DIR OUT_DIR; do [ -n "${!v:-}" ] || { echo "assemble.sh: $v is not set"; exit 2; }; done
OUTD=$OUT_DIR/$TAG; mkdir -p "$OUTD"; chmod 700 "$OUTD"
R=$(mktemp -d "${TMPDIR:-/tmp}/ax1800-rootfs.XXXX"); trap 'chmod -R u+w "$R"; rm -rf "$R"' EXIT
tar xf "$B/rootfs.tar" -C "$R" --exclude='./dev/*' 2>/dev/null || tar xf "$B/rootfs.tar" -C "$R"
chmod -R u+rwX "$R"
rm -rf "$R"/usr/include "$R"/usr/share/{man,doc,info,locale,apk} "$R"/var/cache "$R"/usr/lib/pkgconfig "$R"/etc/apk "$R"/lib/apk
find "$R" -name '*.a' -delete
mkdir -p "$R"/{proc,sys,dev,tmp,run,data,mnt,root/.ssh,var/log,var/lib/patronus,var/lib/misc,etc/dropbear,etc/ssh/sshd_config.d,etc/patronus/tls}
install -m755 "$B/patronus-cli" "$R/usr/bin/patronus-cli"
ln -sf patronus-cli "$R/usr/bin/patronus"
ln -sf patronus-cli "$R/usr/bin/patronus-web"          # multi-call build
# Kernel + modules + the packages the updater keeps current come from the board's binhost lane (arm64-ax1800), not from files this script
# picks itself: pkg-lane.py takes the signed lane (home binhost first, GitHub mirror second, as the device does), unpacks the closure of
# the world list into the root and writes /etc/patronus/pkg/world, base-installed and contents/, so a fresh image and the lane agree on versions and
# ABI. The FIT kernel goes to the kernel volume of the sysupgrade tar (not into the root squashfs). If the lane cannot be reached the build does NOT stop: it uses the lists stored in the repository (lane-lists/) and the kernel tar of the stored kernel version, and says so
# (log line "LISTS STORED IN THE REPOSITORY", usr/share/patronus/pkg/lane-source in the image). Without stored lists it stops.
# The OpenWrt Wi-Fi firmware and board data stay in the base (they are not packages; a unit's calibration data is made on the device).
REPO=$(cd "$HERE/../../.." && pwd)
S=$STOCK_ROOT
cp -a "$S/lib/firmware" "$R/lib/"
FIT=$(mktemp "${TMPDIR:-/tmp}/ax1800-fit.XXXXXX")
python3 -I "$HERE/../../embedded-common/pkg-lane.py" install --root "$R" --lane arm64-ax1800 --chost aarch64-unknown-linux-musl --key "$REPO/keys/ctg-binhost.asc" \
  --world "sys-kernel/patronus-kernel-ax1800 net-wireless/hostapd" --cache "${LANE_CACHE:-$OUT_DIR/.lane-cache}" \
  --lists-dir "$HERE/lane-lists" --fallback-tar "sys-kernel/patronus-kernel-ax1800=https://git.canutethegreat.com/api/packages/CanuteTheGreat/generic/patronus-kernel-ax1800/{ver}/patronus-kernel-ax1800-{ver}.tar.xz" \
  --extract-out "usr/share/patronus/kernel/ax1800.fit=$FIT" || { echo "assemble.sh: the lane arm64-ax1800 could not be used: no image without it"; exit 1; }
# the program itself is a package of the lane too (docs 14.8): this image carries the binary of this build as net-firewall/patronus <version>; the lane gets the same file from the gated build
. "$REPO/ci/buildinfo.sh"   # PATRONUS_BUILD_EPOCH = commit time: the package version is the version of the payload built from this source
if PV=$(bash "$HERE/../../embedded-common/router-payload.sh" version 2>/dev/null); then bash "$HERE/../../embedded-common/router-payload.sh" lists "$R" "$PV"; else echo "assemble.sh: NOTE: no commit time for this source: the program is not recorded as a package (no update of it through the lane)"; fi
KV=$(ls "$R/lib/modules"); [ -n "$KV" ] || { echo "assemble.sh: the lane's kernel package has no modules"; exit 1; }
mkdir -p "$R/etc/modules.d"; cp -a "$R"/usr/share/patronus/kernel/modules.d/. "$R/etc/modules.d/"
[ ! -d "$R/usr/share/patronus/kernel/modules-boot.d" ] || { mkdir -p "$R/etc/modules-boot.d"; cp -a "$R"/usr/share/patronus/kernel/modules-boot.d/. "$R/etc/modules-boot.d/"; }
rm -rf "$R/usr/share/patronus/kernel"
[ -s "$R/lib/modules/$KV/modules.dep" ] || { echo "assemble.sh: the lane's modules have no modules.dep"; exit 1; }
for f in services protocols; do [ -e "$R/etc/$f" ] || cp "$S/etc/$f" "$R/etc/$f"; done
# overlay (early boot, board glue, ath11k caldata, AP renderer, flash tool, Patronus config); examples stay out of the image
cp -a "$HERE"/overlay/. "$R/"; rm -f "$R"/etc/patronus/*.example
# release signing key: gpgv keyring (binary) for the flash guard + the armoured copy (same file as keys/release-signing.asc)
REPO=$(cd "$HERE/../../.." && pwd); mkdir -p "$R/usr/share/openpgp-keys"
install -m644 "$REPO/keys/release-signing.asc" "$R/usr/share/openpgp-keys/errantsolutions.asc"
gpg --batch --quiet --dearmor < "$REPO/keys/release-signing.asc" > "$R/usr/share/openpgp-keys/errantsolutions.gpg"; chmod 644 "$R/usr/share/openpgp-keys/errantsolutions.gpg"
ln -sf /usr/sbin/patronus-init "$R/sbin/init"
# ETPhoneHome router client (every variant, owner rule): the pinned release package (etph.pin), sha256-verified, client only
. "$HERE/etph.pin"
E=${ETPH_IPK_FILE:-$(sh "$HERE/fetch-etph.sh" "${ETPH_CACHE:-$OUT_DIR/.etph-cache}")}
echo "$ETPH_SHA256  $E" | sha256sum -c - >/dev/null || { echo "assemble.sh: $E is not the pinned ETPhoneHome $ETPH_VERSION"; exit 1; }
EX=$(mktemp -d "${TMPDIR:-/tmp}/etph-ipk.XXXX"); tar xzf "$E" -C "$EX" ./data.tar.gz 2>/dev/null || tar xzf "$E" -C "$EX" data.tar.gz
tar xzf "$EX/data.tar.gz" -C "$R" ./usr/sbin/etphonehome 2>/dev/null || tar xzf "$EX/data.tar.gz" -C "$R" usr/sbin/etphonehome; rm -rf "$EX"
chmod 755 "$R/usr/sbin/etphonehome"; mkdir -p "$R/etc/etph"; chmod 700 "$R/etc/etph"
# web login of system users through PAM: local accounts only
mkdir -p "$R/etc/pam.d"
printf '#%%PAM-1.0\n# Patronus web UI login (embedded tier): system users in /etc/passwd + /etc/shadow\nauth     required pam_unix.so\naccount  required pam_unix.so\n' > "$R/etc/pam.d/patronus"
printf '#%%PAM-1.0\nauth     required pam_deny.so\naccount  required pam_deny.so\npassword required pam_deny.so\nsession  required pam_deny.so\n' > "$R/etc/pam.d/other"
for d in "$R/usr/lib/security" "$R/lib/security"; do [ -d "$d" ] || continue; find "$d" -name 'pam_*.so' ! -name pam_unix.so ! -name pam_deny.so ! -name pam_permit.so -delete; done
if [ -n "${SYSTEMD_TREE:-}" ]; then
  tar xf "$SYSTEMD_TREE" -C "$R" --exclude='./usr/lib/udev' --exclude='./usr/lib/systemd/catalog' --exclude='./usr/include' \
      --exclude='./usr/share/man' --exclude='./usr/share/doc' --exclude='./usr/share/locale' --exclude='./usr/lib/pkgconfig' \
      --exclude='./usr/share/pkgconfig' --exclude='./usr/lib/systemd/network' --exclude='./usr/share/zsh' --exclude='./usr/share/bash-completion' \
      --exclude='./etc/X11' --exclude='./etc/xdg' --exclude='./usr/sbin/init'
  # udev/devtmpfs: the OpenWrt kernel has devtmpfs and the early boot needs no udev; interactive/debug tools stay out
  for f in usr/bin/udevadm usr/lib/libudev.so* usr/bin/busctl usr/bin/systemd-analyze usr/bin/systemd-cgtop usr/bin/systemd-creds \
           usr/bin/varlinkctl usr/bin/systemd-dissect usr/bin/systemd-repart usr/bin/bootctl usr/bin/kernel-install usr/bin/systemd-cryptenroll \
           usr/lib/systemd/systemd-udevd usr/lib/systemd/systemd-bsod usr/lib/systemd/systemd-pcrextend usr/lib/systemd/systemd-pcrlock; do
    rm -f "$R"/$f; done
  # udev: removed above (devtmpfs does /dev, the early boot needs no udev), so its units and their wants links go too;
  # ldconfig.service is glibc's linker cache (musl has none: it fails on every boot)
  for u in ldconfig.service systemd-udevd.service systemd-udevd-control.socket systemd-udevd-kernel.socket systemd-udevd-varlink.socket \
           systemd-udev-settle.service systemd-udev-trigger.service systemd-udev-load-credentials.service systemd-hwdb-update.service; do
    rm -f "$R/usr/lib/systemd/system/$u"; find "$R/usr/lib/systemd/system" -name "$u" -type l -delete; done
  cp -a "$HERE"/overlay-systemd/. "$R/"
  GENTOO_FILES="$HERE/../../../gentoo/net-firewall/patronus/files"
  install -m644 "$GENTOO_FILES"/*@.service "$R/usr/lib/systemd/system/"
  for t in mount umount; do [ -e "$R/usr/bin/$t" ] || ln -sf /bin/busybox "$R/usr/bin/$t"; done   # systemd runs /usr/bin/mount for mount units
  echo "INIT=systemd" > "$R/etc/patronus-init"
else
  tar xf "$OPENRC_TREE" -C "$R" --exclude='./usr/share/man' --exclude='./usr/share/doc' --exclude='./usr/include' --exclude='./usr/lib/pkgconfig' --exclude='./sbin/init'
  # stock scripts for mounts/devices/consoles are replaced by the early boot (no fstab, read-only squashfs root): keep functions + shutdown
  for f in "$R"/etc/init.d/*; do case "${f##*/}" in functions.sh|killprocs|mount-ro|savecache|hostapd) ;; *) rm -f "$f";; esac; done
  rm -rf "$R"/etc/runlevels/{sysinit,boot,default,nonetwork} "$R"/etc/conf.d/* "$R"/usr/share/openrc/support 2>/dev/null || true
  cp -a "$HERE"/overlay-openrc/. "$R/"
  GENTOO_FILES="$HERE/../../../gentoo/net-firewall/patronus/files"
  for t in "$GENTOO_FILES"/*@.service; do n=$(basename "$t" @.service); [ -f "$GENTOO_FILES/$n.initd" ] && install -m755 "$GENTOO_FILES/$n.initd" "$R/etc/init.d/$n"; done
  mkdir -p "$R"/etc/runlevels/{sysinit,boot,default,shutdown}
  for s in patronus-syslogd patronus-klogd patronus-board patronus-etph sshd chronyd patronus-apply patronus-applyd patronus-web; do
    [ -x "$R/etc/init.d/$s" ] || { echo "missing OpenRC service $s"; exit 1; }; ln -sf /etc/init.d/$s "$R/etc/runlevels/default/$s"; done
  : > "$R/etc/fstab"
  # reboot/halt/poweroff go through openrc-shutdown (busybox's would signal openrc-init to HALT instead)
  for c in reboot:-r halt:-H poweroff:-p; do printf '#!/bin/sh\nexec /sbin/openrc-shutdown %s now "$@"\n' "${c#*:}" > "$R/sbin/${c%%:*}"; chmod 755 "$R/sbin/${c%%:*}"; done
  echo "INIT=openrc" > "$R/etc/patronus-init"
fi
LOG_INIT=openrc; [ -z "${SYSTEMD_TREE:-}" ] || LOG_INIT=systemd
sh "$HERE/../../embedded-common/install-boot-logs" "$R" "$LOG_INIT"
sh "$HERE/../../embedded-common/install-health" "$R" "$LOG_INIT"
sh "$HERE/../../embedded-common/install-update" "$R" "$LOG_INIT"
sh "$HERE/../../embedded-common/install-pkg" "$R" ax1800 aarch64-unknown-linux-musl arm64-ax1800
sh "$HERE/../../embedded-common/install-motd" "$R" "$LOG_INIT"
sh "$HERE/../../embedded-common/install-rustinion" "$R" "$LOG_INIT"
# busybox applet links for every applet the image has no real tool for
while read -r a; do
  [ -n "$a" ] || continue
  for d in bin sbin usr/bin usr/sbin; do if [ -e "$R/$d/$a" ] || [ -L "$R/$d/$a" ]; then continue 2; fi; done
  ln -sf /bin/busybox "$R/bin/$a"; done < "$HERE/busybox-applets.txt"
# accounts + per-unit secrets
grep -q '^root:' "$R/etc/passwd" 2>/dev/null || echo 'root:x:0:0:root:/root:/bin/sh' >> "$R/etc/passwd"
sed -i 's#^root:[^:]*:0:0:.*#root:x:0:0:root:/root:/bin/sh#' "$R/etc/passwd"
for u in 'nobody:x:65534:65534:nobody:/:/bin/false' 'chrony:x:980:980:chrony:/var/lib/chrony:/bin/false' 'sshd:x:22:22:sshd privilege separation:/run/sshd:/bin/false'; do grep -q "^${u%%:*}:" "$R/etc/passwd" || echo "$u" >> "$R/etc/passwd"; done
for g in 'root:x:0:' 'nobody:x:65534:' 'patronus:x:900:' 'shadow:x:42:' 'chrony:x:980:' 'sshd:x:22:'; do grep -q "^${g%%:*}:" "$R/etc/group" 2>/dev/null || echo "$g" >> "$R/etc/group"; done
U=$UNIT_DIR
{ cat "$U/shadow-root"; grep -v '^root:' "$R/etc/shadow" 2>/dev/null || true; } > "$R/etc/shadow.new"; mv "$R/etc/shadow.new" "$R/etc/shadow"; chmod 600 "$R/etc/shadow"
install -m600 "$U/authorized_keys" "$R/root/.ssh/authorized_keys"; chmod 700 "$R/root/.ssh"
# package-managed login accounts (ACCOUNTS_DIR, e.g. the owner's from the private overlay): reconciled into the live /etc at every boot
install -m755 "$HERE/../../embedded-common/accounts-sync" "$R/usr/libexec/patronus/accounts-sync"
if [ -n "${ACCOUNTS_DIR:-}" ]; then
  [ -d "$ACCOUNTS_DIR" ] || { echo "assemble.sh: ACCOUNTS_DIR $ACCOUNTS_DIR is not a directory"; exit 2; }
  mkdir -p "$R/usr/share/patronus"; chmod 700 "$R/usr/share/patronus"; rm -rf "$R/usr/share/patronus/accounts.d"; cp -a "$ACCOUNTS_DIR" "$R/usr/share/patronus/accounts.d"
  chmod -R go-rwx "$R/usr/share/patronus/accounts.d"; chmod 755 "$R/usr/share/patronus"
fi
# the unit's dropbear host keys are NOT used by the image any more: they are the migration source of the OpenSSH host keys (sshd-run converts
# them with dropbearconvert on first start, same key identity), then /etc/ssh/ssh_host_* on the /data overlay is authoritative
install -m600 "$U"/dropbear_*_host_key "$R/etc/dropbear/"
# the owner's SSH CA trust, the SAME files the full tier gets from the ctg-ssh-ca-fleet package (etc/ctg-ssh-ca/user_ca.pub + etc/ssh/sshd_config.d/30-ctg-user-ca.conf:
# TrustedUserCAKeys + RevokedKeys). FLEET_SSH_DIR is a tree of that package's files (embedded-common/fleet-ssh-from-overlay.sh extracts it from the private
# overlay, never hand-copied; CI uses a throwaway CA). Without it the image cannot honour CA certificates: refuse, unless the build says so (NO_SSH_CA=1).
if [ -n "${FLEET_SSH_DIR:-}" ]; then
  for f in etc/ctg-ssh-ca/user_ca.pub etc/ssh/sshd_config.d/30-ctg-user-ca.conf; do [ -s "$FLEET_SSH_DIR/$f" ] || { echo "assemble.sh: FLEET_SSH_DIR lacks $f"; exit 2; }; done
  mkdir -p "$R/etc/ctg-ssh-ca" "$R/etc/ssh/sshd_config.d"
  install -m644 "$FLEET_SSH_DIR/etc/ctg-ssh-ca/user_ca.pub" "$R/etc/ctg-ssh-ca/user_ca.pub"
  install -m644 "$FLEET_SSH_DIR/etc/ssh/sshd_config.d/30-ctg-user-ca.conf" "$R/etc/ssh/sshd_config.d/30-ctg-user-ca.conf"
elif [ "${NO_SSH_CA:-}" != 1 ]; then echo "assemble.sh: FLEET_SSH_DIR is not set: this image would not honour the owner's SSH CA (NO_SSH_CA=1 builds one on purpose)"; exit 2; fi
# OpenSSH without PAM refuses an account whose password field starts with '!' (locked), even for key logins: root must keep a real hash or '*'
if grep -E '^root:!' "$U/shadow-root" >/dev/null; then echo "assemble.sh: root's shadow entry is locked ('!'): OpenSSH (UsePAM no) would refuse root's key login; use '*' or a hash"; exit 2; fi
if [ -f "$U/ap.env" ]; then install -m600 "$U/ap.env" "$R/etc/patronus/ap.env"; fi
echo "$HW_DEVICE_HOSTNAME" > "$R/etc/hostname"; printf '127.0.0.1 localhost\n' > "$R/etc/hosts"
ln -sf /tmp/resolv.conf.auto "$R/etc/resolv.conf"
ln -sf /proc/self/mounts "$R/etc/mtab"
rm -rf "$R/var/run"; ln -s ../run "$R/var/run"
. "$R/etc/patronus-init"
. "$HERE/../../buildinfo.sh"
cat > "$R/etc/patronus-release" <<EOT
$(PB_ROOT=$HERE/../../.. pb_release_lines "$HERE/../../..")
PATRONUS_TIER=embedded
ETPH=$ETPH_VERSION
FEATURES=$(cat "$B/features" 2>/dev/null || echo unknown)
BOARD=$BOARD
BUILD=$TAG
BUILD_DATE=$(date -u -d "@${SOURCE_DATE_EPOCH:-$(date +%s)}" +%F)
INIT=$INIT
SOURCE=patronus ${SOURCE_REV:-unknown}
KERNEL=$HW_KERNEL_LABEL $KV (stock FIT, unchanged)
WIFI_KMODS=$(sed -n 's/^TAG=//p' "$R/usr/share/patronus/wifi-kmods.manifest" 2>/dev/null || true)
EOT
[ -n "$(sed -n 's/^WIFI_KMODS=//p' "$R/etc/patronus-release")" ] || sed -i 's/^WIFI_KMODS=$/WIFI_KMODS=stock/' "$R/etc/patronus-release"
chmod 755 "$R"; chmod 1777 "$R/tmp"
"$HERE/check-rootfs.sh" "$R"
P=(-p "/dev/console c 600 0 0 5 1" -p "/dev/null c 666 0 0 1 3" -p "/dev/ttyMSM0 c 600 0 0 248 0")
mksquashfs "$R" "$OUTD/root.squashfs" -comp xz -b 256K -noappend -no-xattrs -all-root -quiet "${P[@]}"
# OpenWrt sysupgrade tar: the stock FIT kernel (identical bytes) + our root + patronus-release + sha256 of both (what
# patronus-flash checks), then fwtool metadata (what OpenWrt's `sysupgrade -T` checks)
W=$(mktemp -d); D=$W/sysupgrade-$BOARD_DIR; mkdir -p "$D"
tar xf "$STOCK_SYSUPGRADE" -C "$W" --wildcards '*/CONTROL'
cp "$FIT" "$D/kernel"; rm -f "$FIT"   # the FIT of the lane's kernel package (the same bytes OpenWrt ships)
[ "$(head -c4 "$D/kernel" | od -An -tx1 | tr -d ' ')" = d00dfeed ] || { echo "assemble.sh: the stock kernel is not a FIT"; exit 1; }
cp "$OUTD/root.squashfs" "$D/root"; cp "$R/etc/patronus-release" "$D/patronus-release"
(cd "$D" && sha256sum kernel root > patronus.sha256)
# release signature of patronus.sha256 (it binds kernel + root): carried in the fwtool metadata, so the tar keeps exactly the
# members every older patronus-flash accepts and OpenWrt's sysupgrade ignores the extra JSON key
SIG=$W/patronus.sha256.sig; SIGARGS=()
if [ -n "${RELEASE_SIGNING_KEY:-}" ]; then
  GH=$(mktemp -d "${TMPDIR:-/tmp}/relsign.XXXX"); chmod 700 "$GH"
  printf '%s\n' "$RELEASE_SIGNING_KEY" | gpg --homedir "$GH" --batch --quiet --import 2>/dev/null
  gpg --homedir "$GH" --batch --quiet --pinentry-mode loopback --passphrase '' --detach-sign --output "$SIG" "$D/patronus.sha256"
  gpgconf --homedir "$GH" --kill all >/dev/null 2>&1 || true; rm -rf "$GH"
  # must verify with the keyring that goes into the image (a foreign key would make every box refuse this image)
  GV=$(mktemp -d); GNUPGHOME=$GV gpgv --keyring "$R/usr/share/openpgp-keys/errantsolutions.gpg" "$SIG" "$D/patronus.sha256" 2>/dev/null \
    || { rm -rf "$GV"; echo "assemble.sh: the signature does not verify with keys/release-signing.asc (RELEASE_SIGNING_KEY is not the release key)"; exit 1; }
  rm -rf "$GV"; SIGARGS=(--sig "$SIG"); echo "release signature: patronus.sha256 signed"
elif [ "${ALLOW_UNSIGNED:-}" = 1 ]; then echo "assemble.sh: WARNING: unsigned test build (ALLOW_UNSIGNED=1): patronus-flash refuses to install it"
else echo "assemble.sh: RELEASE_SIGNING_KEY is not set: refusing to build an unsigned upgrade image (ALLOW_UNSIGNED=1 for a test build)"; exit 1; fi
OUT_TAR=$OUTD/patronus-$TAG-$BOARD_DIR-sysupgrade.tar
(cd "$W" && tar cf "$OUT_TAR" --owner=0 --group=0 --sort=name sysupgrade-$BOARD_DIR)
ALSO=$(echo "$HW_DEVICE_BOARD_ALIASES" | tr ' ' ',')
"$HERE/fwmeta.py" add "$OUT_TAR" "$BOARD" --version "$TAG" ${ALSO:+--also "$ALSO"} "${SIGARGS[@]}"
# factory.ubi: the UBI image GL's U-Boot web recovery writes to mtd "rootfs" (layout = OpenWrt's factory.ubi for this
# board: kernel id 0, rootfs id 1, rootfs_data id 2 with autoresize; checked by nand-budget.sh/ubi-layout.py below)
cat > "$W/ubinize.cfg" <<EOT
[kernel]
mode=ubi
vol_id=0
vol_type=dynamic
vol_name=kernel
image=$D/kernel

[rootfs]
mode=ubi
vol_id=1
vol_type=dynamic
vol_name=rootfs
image=$D/root

[rootfs_data]
mode=ubi
vol_id=2
vol_type=dynamic
vol_name=rootfs_data
vol_size=1MiB
vol_flags=autoresize
EOT
OUT_UBI=$OUTD/patronus-$TAG-$BOARD_DIR-factory.ubi; OUT_BIN=$OUTD/patronus-$TAG-$BOARD_DIR-factory.bin
ubinize -o "$OUT_UBI" -p "$HW_NAND_PEB_BYTES" -m "$HW_NAND_MIN_IO" -s "$HW_NAND_MIN_IO" -Q "${UBI_IMAGE_SEQ:-$(date +%s)}" "$W/ubinize.cfg"
# factory.bin: for the GL stock firmware's upgrade page ("keep settings" off) = factory.ubi + fwtool metadata, like OpenWrt's
cp "$OUT_UBI" "$OUT_BIN"; "$HERE/fwmeta.py" add "$OUT_BIN" "$BOARD" --version "$TAG" ${ALSO:+--also "$ALSO"}
cp "$D/kernel" "$OUTD/.kernel"; rm -rf "$W"
(cd "$OUTD" && sha256sum root.squashfs patronus-$TAG-* > sha256sums)
# detached .asc for every output file (images written by U-Boot / GL's web UI can only be checked this way, before flashing)
if [ -n "${RELEASE_SIGNING_KEY:-}" ]; then (cd "$OUTD" && RELEASE_PUBKEY="$REPO/keys/release-signing.asc" bash "$REPO/gentoo/live-iso/common/sign-artifacts.sh" sha256sums root.squashfs patronus-$TAG-*-sysupgrade.tar patronus-$TAG-*-factory.ubi patronus-$TAG-*-factory.bin); fi
unsquashfs -s "$OUTD/root.squashfs" | grep -E 'Filesystem size|Compression|Block size'
rc=0; sh "$HERE/nand-budget.sh" "$OUTD/root.squashfs" "$OUTD/.kernel" "$OUT_UBI" > "$OUTD/nand-budget.txt" 2>&1 || rc=$?; cat "$OUTD/nand-budget.txt"
{ echo "build=$TAG init=$INIT"; for f in $(cd "$OUTD" && ls root.squashfs patronus-$TAG-*); do awk -v f="$f" -v n="$(stat -c%s "$OUTD/$f")" 'BEGIN{printf "%s %d bytes (%.2f MiB)\n", f, n, n/1048576}'; done
  echo "rootfs_unpacked_kib=$(du -sk "$R" | cut -f1)"; } > "$OUTD/sizes.txt"
cat "$OUTD/sizes.txt"; ls -l "$OUTD"
rm -f "$OUTD/.kernel"; exit "$rc"
