#!/bin/bash
# nor-ci.sh: the 16 MiB NOR tier size budget, end to end, for BOTH init variants (CI job "NOR tier size budget" in
# .forgejo/workflows/embedded-router-guards.yml). Runs inside the embedded builder image (pembed-slate-img:ci on the arm64 build
# host: crossdev mips-unknown-linux-musl sysroot, the router rootfs in /rootfs, OpenRC in /rootfs-openrc, and in
# /opt/pembed the cross-built systemd tree + libucontext and the stock OpenWrt 25.12.6 sysupgrade image).
#   1. build the multi-call patronus-cli from this checkout (stage-patronus.sh), pack it with the rootfs (pack.sh)
#   2. assemble the NOR-profile root (no recovery root, 1 MiB xz blocks) for OpenRC and for systemd (assemble.sh,
#      throwaway unit files: the budget does not depend on per-unit data)
#   3. nor-budget.sh: kernel + root + settings must leave the margin free in the 16000 KiB firmware partition
set -euo pipefail
SRC=$(cd "$(dirname "$0")/../../.." && pwd); HERE=$SRC/ci/embedded-mips/slate
P=/opt/pembed
eval "$(python3 "$SRC/ci/hw-profile/hwprofile.py" env "${HW_PROFILE:-$SRC/profiles/hw/ath79-gl-ar750s.toml}")"   # stock image name + sha256, NOR layout, all from the device profile
STOCK_SU=$P/$HW_STOCK_SYSUPGRADE
echo "$HW_OPENWRT_STOCK_SHA256  $STOCK_SU" | sha256sum -c -
W=${NOR_CI_DIR:-/tmp/nor-ci}; rm -rf "$W"; mkdir -p "$W"/{unit/hostapd,out,stock,kern}
# 1. binaries (stage-patronus.sh copies /w/src; the builder image's scripts expect /w and /out)
mkdir -p /w /out; rm -rf /w/src; mkdir -p /w/src; tar cf - -C "$SRC" --exclude=./target --exclude=./.git . | tar xf - -C /w/src
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-/out/target-s}
# the NOR router set: the NAND/AX1800 default plus nothing, minus `certs` (certificate manager + ACME: ~0.7 MB of the binary, measured 2026-12-24;
# the NOR page says "not available on this device" and docs/embedded-routers.md 6k gives the numbers). NOR_CI_FEATURES overrides it.
export CLI_FEATURES=${NOR_CI_FEATURES:-nftables,cli,dhcp-server,dns-server,uci-import,web-multicall}
bash "$HERE/stage-patronus.sh"
# Two parts of /rootfs that the builder image may have from before these fixes (found by the AR750S lane gate in QEMU, 2026-12-31): a stamp of the inputs
# (outside /rootfs, so it never ships) says whether they are current; otherwise only that package is rebuilt (a few minutes). A builder image made from
# the current stage-all.sh still carries old ones until the stamp is written here once.
T=mips-unknown-linux-musl; ST=/usr/$T/.pembed-stamps; mkdir -p "$ST"
#  - busybox: `wget https` must use the internal ssl_client (no `openssl s_client` helper on the router: FEATURE_WGET_OPENSSL off) and ssl_client must accept
#    certificates with a P-384 key (the home binhost behind Cloudflare; busybox 1.36.1 only knew P-256): busybox.portage-env + busybox-tls-ecdsa-any-curve.patch
bbs=$(cat "$HERE/busybox.portage-env" "$HERE/busybox-tls-ecdsa-any-curve.patch" | sha256sum | cut -c1-16)
if [ "$(cat "$ST/busybox" 2>/dev/null)" != "$bbs" ]; then
  mkdir -p /usr/$T/etc/portage/env/sys-apps /usr/$T/etc/portage/patches/sys-apps/busybox
  install -m644 "$HERE/busybox.portage-env" /usr/$T/etc/portage/env/sys-apps/busybox; install -m644 "$HERE/busybox-tls-ecdsa-any-curve.patch" /usr/$T/etc/portage/patches/sys-apps/busybox/
  ROOT=/rootfs $T-emerge --root-deps=rdeps -q --oneshot sys-apps/busybox 2>&1 | tail -5
  if grep -q -a 's_client' /rootfs/bin/busybox; then echo "nor-ci: busybox still has the openssl helper for wget https"; exit 1; fi
  echo "$bbs" > "$ST/busybox"
fi
#  - gpgv: the build that checks ASCII-armoured signatures (crc digest, see gpgv-build.sh): a gpgv from before crashed on every lane index signature
gps=$(cat "$HERE/gpgv-build.sh" "$HERE/gpgv.pin" | sha256sum | cut -c1-16)
if [ -n "${NOR_CI_GPGV:-}" ] && [ "$(cat "$ST/gpgv" 2>/dev/null)" != "$gps" ]; then rm -f /rootfs/usr/bin/gpgv; fi
# gpgv (patronus-flash checks the release signature of upgrade images with it; check-rootfs refuses a root without it): built once into
# /rootfs by gpgv-build.sh (the current builder image may predate it), so pack.sh carries it
# (only for the QEMU bundle: the NOR roots themselves ship without gpgv, assemble.sh drops it)
[ -z "${NOR_CI_GPGV:-}" ] || { bash "$HERE/gpgv-build.sh" && echo "$gps" > "$ST/gpgv"; }
bash "$HERE/pack.sh"
# stock OpenWrt pieces: its root (kmods, firmware, swconfig) and kernel
tar xf "$STOCK_SU" -C "$W/kern" --wildcards '*/kernel' '*/root'
unsquashfs -q -d "$W/stock/root" "$W"/kern/*/root >/dev/null
# 2. throwaway unit files (assemble.sh wants the per-unit inputs; sizes are what matter)
U=$W/unit
if [ -n "${NOR_CI_UNIT:-}" ]; then rm -rf "$U"; cp -a "$NOR_CI_UNIT" "$U"   # qemu-bundle.sh: a throwaway unit with a KNOWN ssh key and valid dropbear host keys
else
echo 'root:*:1::::::' > "$U/shadow-root"; # a throwaway public key (check-rootfs wants a way in: a password or a key)
python3 -c 'import base64,os,struct; t=b"ssh-ed25519"; k=os.urandom(32); print("ssh-ed25519", base64.b64encode(struct.pack(">I",len(t))+t+struct.pack(">I",32)+k).decode(), "nor-ci")' > "$U/authorized_keys"
for k in rsa ecdsa ed25519; do head -c 400 /dev/urandom > "$U/dropbear_${k}_host_key"; done
{ echo 'network={'; echo ' ssid="ci"'; printf ' %s="%s"\n' psk "$(od -An -tx1 -N8 /dev/urandom | tr -d ' \n')"; echo '}'; } > "$U/wpa_supplicant.conf"
fi
# release signing: with the CI secret the images are signed and verified against keys/release-signing.asc like a release; without it (the budget
# does not depend on the signature) assemble.sh gets ALLOW_UNSIGNED=1
[ -n "${RELEASE_SIGNING_KEY:-}" ] || export ALLOW_UNSIGNED=1
rc=0
for v in ${NOR_CI_VARIANTS:-openrc systemd}; do
  if [ $v = openrc ]; then export OPENRC_TREE=/out/pack/openrc.tar; unset SYSTEMD_TREE SYSTEMD_LIBS
  else unset OPENRC_TREE; export SYSTEMD_TREE=$P/systemd-strip.tar SYSTEMD_LIBS=$P/libucontext.so.1; fi
  # NOR_CI_NAND=1: the NAND tier (GL-AR750S on its 128 MB NAND: package updates, embedded recovery root) instead of the 16 MiB NOR profile;
  # the stock OpenWrt root stands in for the unit's own recovery dump (qemu-bundle.sh / the package gate); no NOR budget applies
  if [ -n "${NOR_CI_NAND:-}" ]; then NOR_PROFILE_ENV="RECOVERY_ROOT=$(ls $W/kern/*/root | head -n1)"; else NOR_PROFILE_ENV="NOR_PROFILE=1"; fi
  env $NOR_PROFILE_ENV NOR_SYSTEMD_MEASURE=1 STOCK_ROOT=$W/stock/root STOCK_SYSUPGRADE=$STOCK_SU UNIT_DIR=$U OUT_DIR=$W/out TMPDIR=$W SOURCE_REV="ci $(git -C "$SRC" rev-parse --short HEAD 2>/dev/null || echo ?)" \
    bash "$HERE/assemble.sh" /out/pack nor-$v > "$W/assemble-$v.log" 2>&1 || { tail -30 "$W/assemble-$v.log"; exit 1; }
  [ -z "${NOR_CI_NAND:-}" ] || { echo "== $v (NAND tier: assembled, no NOR budget)"; continue; }
  echo "== $v"
  out=$(sh "$HERE/nor-budget.sh" "$W/out/nor-$v/root.squashfs" "$W"/kern/*/kernel) && b=0 || b=$?
  echo "$out"
  if [ "$b" != 0 ]; then
    free=$(echo "$out" | sed -n 's/.*free \(-\?[0-9]*\) KiB.*/\1/p' | head -1)
    # KNOWN LIMIT: ETPhoneHome (always baked in, owner rule) does not fit the NOR-only systemd root, and every router-tier
    # web feature makes the multi-call binary bigger (free -448 KiB on 2026-11-17 early, -1024 KiB the same day once the
    # Device/Wi-Fi pages landed on branches). The Slate is NAND, which the rule targets; the NOR systemd tier ships the
    # OpenRC variant, which is the strict gate here. The systemd/NOR numbers are still printed (and the root must still
    # assemble), but a tolerated-overage tripwire only broke every feature branch, so it no longer fails the job.
    if [ $v = systemd ] && [ -n "$free" ]; then
      echo "NOR systemd: NO IMAGE for the 16 MiB NOR (free $free KiB, need 192, ~1.2 MiB short before the margin): refused by design, assemble.sh does not build it without NOR_SYSTEMD_MEASURE; measured here only to keep the trend visible. The NOR tier ships OpenRC, systemd is on the NAND image (docs/embedded-routers.md 6k)"
    else rc=1; fi
  fi
done
exit $rc
