#!/bin/sh
# check-rootfs.sh <root>: refuse an image that would boot into a box nobody can reach (each check = a failed real flash).
#  - wpa_supplicant is built with CONFIG_NO_CONFIG_WRITE: `update_config` is a parse error, the uplink never comes up (p1)
#  - root must log in with a shell that exists in the image and defer to shadow (Gentoo ships root:!:...:/bin/bash, p2)
#  - dnsmasq needs the nobody user and /var/lib/misc; patronus-guard and patronus-flash must be there (the way back)
R=${1:?usage: check-rootfs.sh <root>}; bad=0
fail() { echo "check-rootfs: $*" >&2; bad=1; }
W=$R/etc/wpa_supplicant/wpa_supplicant.conf
[ -f "$W" ] || fail "no $W (the Wi-Fi uplink)"
[ -f "$W" ] && grep -q '^[[:space:]]*update_config' "$W" && fail "wpa_supplicant.conf: drop update_config (CONFIG_NO_CONFIG_WRITE build)"
r=$(grep '^root:' "$R/etc/passwd" 2>/dev/null)
case "$r" in root:x:0:0:*) ;; *) fail "root passwd line must be root:x:0:0:... (got '${r%%:*}:${r#*:}' )";; esac
sh=${r##*:}
[ -n "$sh" ] && { [ -x "$R$sh" ] || [ -L "$R$sh" ]; } || fail "root shell '$sh' missing in the image"
grep -q '^root:[^:!*]' "$R/etc/shadow" 2>/dev/null || [ -s "$R/root/.ssh/authorized_keys" ] || fail "root has neither a password nor an authorized key"
grep -q '^nobody:' "$R/etc/passwd" || fail "no nobody user (dnsmasq)"
[ -d "$R/var/lib/misc" ] || fail "no /var/lib/misc (dnsmasq leases)"
[ -s "$R/etc/services" ] || fail "no /etc/services (busybox wget/nc: bad port 'http', p4)"
[ "${ZONEINFO:-1}" = 0 ] || [ -s "$R/usr/share/zoneinfo/Europe/Berlin" ] || fail "no /usr/share/zoneinfo (System > General time zone is refused without it; ZONEINFO=0 builds without)"
[ -x "$R/usr/libexec/patronus/accounts-sync" ] || fail "missing /usr/libexec/patronus/accounts-sync (package-managed accounts)"
if [ -d "$R/usr/share/patronus/accounts.d" ]; then
  grep accounts-sync "$R/usr/libexec/patronus/early" >/dev/null || fail "early boot never runs accounts-sync"
  for a in "$R"/usr/share/patronus/accounts.d/*/; do [ -s "$a/passwd" ] || fail "account ${a%/}: no passwd line"; done
fi
[ ! -f "$R/etc/patronus/embedded.env" ] || grep -qx 'PATRONUS_AUTH_BACKEND=shadow' "$R/etc/patronus/embedded.env" || fail "embedded.env must set PATRONUS_AUTH_BACKEND=shadow (musl pam_unix cannot verify yescrypt hashes)"
# an AP bridged to the LAN must be encrypted: an open template puts anyone in radio range on the LAN (and through it on the
# upstream network). ALLOW_OPEN_AP=1 at build time is the deliberate exception (e.g. a captive test network).
for c in "$R"/etc/hostapd/*.conf; do [ -f "$c" ] || continue
  if ! grep -E '^wpa=[123]' "$c" >/dev/null || ! grep -E '^(wpa_passphrase|wpa_psk|wpa_psk_file|sae_password)=' "$c" >/dev/null; then
    [ "${ALLOW_OPEN_AP:-}" = 1 ] || fail "${c#$R}: open AP (no wpa=/passphrase); set ALLOW_OPEN_AP=1 only for a deliberate open network"; fi; done
# the daemons a unit needs to be reachable at all: no wpa_supplicant = no Wi-Fi uplink, no dropbear = no ssh, and without them
# nothing can run the way back either (an image from a builder lacking them was flashed once and stranded the unit)
for f in usr/sbin/wpa_supplicant usr/sbin/dropbearmulti usr/sbin/hostapd usr/sbin/dnsmasq sbin/nft bin/busybox; do
  [ -x "$R/$f" ] || fail "missing executable /$f (the unit would boot with no network)"; done
[ -e "$R/usr/sbin/dropbear" ] || [ -L "$R/usr/sbin/dropbear" ] || fail "missing /usr/sbin/dropbear (link to dropbearmulti)"
for f in usr/sbin/patronus-guard usr/sbin/patronus-flash usr/sbin/patronus-init usr/libexec/patronus/early etc/patronus-init etc/pam.d/patronus lib/security/pam_unix.so; do
  [ -e "$R/$f" ] || fail "missing /$f"; done
[ -n "${NOR_PROFILE:-}" ] || [ -e "$R/usr/share/patronus-recovery/openwrt-root.squashfs" ] || fail "missing the recovery root"
# kernel modules: a root boots only on kernels it has modules for. Every kernel it may be booted on (the stock NOR kernel, each
# REQUIRED_KERNELS entry, each kernel shipped for `patronus-flash kernel`) needs lib/modules/<kver>/modules.dep, and the
# KERNELS= list in /etc/patronus-release must match (patronus-flash records it to refuse a rollback onto a root without them)
for k in ${REQUIRED_KERNELS:-}; do [ -s "$R/lib/modules/$k/modules.dep" ] || fail "no modules for kernel $k (lib/modules/$k/modules.dep): the box would boot without network"; done
if [ -d "$R/usr/share/patronus/kernel" ]; then
  [ -s "$R/usr/share/patronus/kernel/SHA256SUMS" ] || fail "shipped kernels without SHA256SUMS"
  for f in "$R"/usr/share/patronus/kernel/*.uImage; do [ -f "$f" ] || continue; k=$(basename "$f" .uImage)
    [ -s "$R/lib/modules/$k/modules.dep" ] || fail "ships kernel $k but has no modules for it"; done
  [ -x "$R/usr/libexec/patronus/nor-kernel" ] || fail "ships kernels but no /usr/libexec/patronus/nor-kernel"
fi
for k in $(ls "$R/lib/modules" 2>/dev/null); do [ -s "$R/lib/modules/$k/modules.dep" ] || fail "lib/modules/$k without modules.dep"; done
if [ -f "$R/etc/patronus-release" ] && grep '^KERNELS=' "$R/etc/patronus-release" >/dev/null; then
  [ "$(sed -n 's/^KERNELS=//p' "$R/etc/patronus-release")" = "$(ls "$R/lib/modules" | tr '\n' ' ' | sed 's/ $//')" ] || fail "KERNELS= in /etc/patronus-release does not match lib/modules"
fi
# the NOR kernel tool needs these applets/tools on the device (a missing one would make the trial or the way back fail)
if [ -x "$R/usr/libexec/patronus/nor-kernel" ]; then
  for b in xxd crc32 awk flash_erase sha256sum unlzma cmp; do
    for d in bin sbin usr/bin usr/sbin; do [ -e "$R/$d/$b" ] || [ -L "$R/$d/$b" ] && continue 2; done; fail "nor-kernel needs $b"; done
fi
# the init system recorded for patronus-init must be in the image (busybox init is not a variant)
. "$R/etc/patronus-init" 2>/dev/null
case "${INIT:-}" in
  openrc)  [ -x "$R/sbin/openrc-init" ] && [ -x "$R/sbin/openrc-run" ] && [ -x "$R/sbin/supervise-daemon" ] || fail "OpenRC variant without openrc-init/openrc-run/supervise-daemon"
           for s in patronus-board patronus-apply patronus-applyd patronus-web dropbear dnsmasq patronus-dhcpc; do [ -x "$R/etc/init.d/$s" ] || fail "OpenRC variant: no /etc/init.d/$s"; done
           [ -x "$R/sbin/reboot" ] && grep -q openrc-shutdown "$R/sbin/reboot" || fail "OpenRC variant: /sbin/reboot must be openrc's (busybox reboot signals openrc-init to HALT)" ;;
  systemd) [ -x "$R/usr/lib/systemd/systemd" ] || fail "systemd variant without /usr/lib/systemd/systemd"
           for u in patronus-network patronus-apply patronus-applyd patronus-web patronus-dropbear; do [ -f "$R/etc/systemd/system/$u.service" ] || fail "systemd variant: no $u.service"; done ;;
  *) fail "/etc/patronus-init must say INIT=openrc or INIT=systemd (got '${INIT:-}')" ;;
esac
[ "$(readlink "$R/sbin/init")" = /usr/sbin/patronus-init ] || fail "/sbin/init must be /usr/sbin/patronus-init"
[ -e "$R/usr/share/patronus-recovery/openwrt-root.squashfs" ] && ! head -c4 "$R/usr/share/patronus-recovery/openwrt-root.squashfs" | grep hsqs >/dev/null && fail "recovery root is not a squashfs"
# ETPhoneHome router client: baked into every variant (owner standing rule). Binary + service + enablement under both inits.
[ -x "$R/usr/sbin/etphonehome" ] && head -c4 "$R/usr/sbin/etphonehome" | grep ELF >/dev/null || fail "ETPhoneHome: no /usr/sbin/etphonehome ELF binary"
[ -x "$R/usr/libexec/patronus/etph-run" ] || fail "ETPhoneHome: no /usr/libexec/patronus/etph-run"
# 5 GHz driver: a root with ath10k needs QCA9887 firmware its driver loads; an upstream-driver root (wifi5.pin) needs firmware-5.bin
if ls "$R"/lib/modules/*/ath10k_core.ko >/dev/null 2>&1; then
  ls "$R"/lib/firmware/ath10k/QCA9887/hw1.0/firmware-*.bin >/dev/null 2>&1 || fail "ath10k without any QCA9887 firmware-N.bin"
  if grep -qx 'WIFI5_DRIVER=upstream' "$R/etc/patronus-release" 2>/dev/null; then
    [ -f "$R/lib/firmware/ath10k/QCA9887/hw1.0/firmware-5.bin" ] || fail "WIFI5_DRIVER=upstream but no QCA9887 firmware-5.bin"
  fi
fi
# the 5 GHz radio's watchdog and the board settings the UI shows (a root without them cannot drop a crashing 5 GHz client)
for f in usr/libexec/patronus/wifi-follow usr/libexec/patronus/board-settings; do [ -x "$R/$f" ] || fail "missing /$f"; done
grep RADIO_WATCH "$R/usr/libexec/patronus/wifi-follow" >/dev/null || fail "wifi-follow without the radio watchdog (RADIO_WATCH)"
case "${INIT:-}" in
  openrc)  [ -x "$R/etc/init.d/patronus-etph" ] && [ -L "$R/etc/runlevels/default/patronus-etph" ] || fail "ETPhoneHome: OpenRC service patronus-etph missing or not in the default runlevel" ;;
  systemd) [ -f "$R/etc/systemd/system/patronus-etph.service" ] && [ -L "$R/etc/systemd/system/multi-user.target.wants/patronus-etph.service" ] || fail "ETPhoneHome: patronus-etph.service missing or not enabled" ;;
esac
# every shared library an ELF in the image needs must be in it (o3: supervise-daemon needed libcap.so.2, so no
# supervised service started). Needs readelf (binutils); skipped without it.
if command -v readelf >/dev/null 2>&1; then
  miss=$(cd "$R" && find . -type f \( -perm -u+x -o -name '*.so*' \) -exec sh -c 'head -c4 "$1" | grep ELF >/dev/null && readelf -d "$1" 2>/dev/null' _ {} \; \
         | sed -n 's/.*NEEDED.*\[\(.*\)\]/\1/p' | sort -u | while read -r l; do
           [ "$l" = libc.so ] || [ -e "$R/usr/lib/$l" ] || [ -e "$R/lib/$l" ] || [ -e "$R/usr/lib/openwrt/$l" ] || [ -e "$R/usr/lib/systemd/$l" ] || echo "$l"; done)
  [ -z "$miss" ] || fail "shared libraries needed but not in the image: $(echo $miss)"
fi
# release signatures of upgrade images (fwcheck.sh, same scheme as the GL-AX1800): gpgv, the release keyring and the checker must be on
# every image, or patronus-flash refuses every upgrade (and an image that cannot check signatures must never ship)
# (NOR_PROFILE=1, the 16 MiB NOR tier, ships without gpgv: it does not fit the flash budget, so patronus-flash refuses every image there, fail closed)
if [ -z "${NOR_PROFILE:-}" ]; then
  [ -x "$R/usr/bin/gpgv" ] || [ -x "$R/bin/gpgv" ] || fail "gpgv missing: patronus-flash could not check release signatures (every upgrade would be refused)"
fi
[ -s "$R/usr/share/openpgp-keys/errantsolutions.gpg" ] || fail "release keyring /usr/share/openpgp-keys/errantsolutions.gpg missing"
[ -r "$R/usr/libexec/patronus/fwcheck.sh" ] || fail "missing /usr/libexec/patronus/fwcheck.sh (the release checks of patronus-flash)"
for b in xxd base64 sha256sum tar; do
  for d in bin sbin usr/bin usr/sbin; do [ -e "$R/$d/$b" ] || [ -L "$R/$d/$b" ] && continue 2; done; fail "patronus-flash's image check needs $b"; done
if [ -n "${NOR_PROFILE:-}" ]; then
  [ -f "$R/etc/patronus/nor-only" ] && [ -x "$R/usr/libexec/patronus/mount-nor-data" ] ||
    fail "NOR image has no persistent settings and boot log mount"
fi
# Build-time backstop for the runtime persistence proof.
[ -x "$R/usr/libexec/patronus/boot-logs" ] || fail "persistent boot log checkpoint helper missing"
case "${INIT:-}" in
  openrc)
    [ -x "$R/etc/init.d/patronus-boot-logs" ] &&
    [ "$(readlink "$R/etc/runlevels/default/patronus-boot-logs")" = /etc/init.d/patronus-boot-logs ] ||
      fail "persistent boot logs are not enabled in OpenRC" ;;
  systemd)
    [ -f "$R/etc/systemd/system/patronus-boot-logs.service" ] &&
    [ "$(readlink "$R/etc/systemd/system/multi-user.target.wants/patronus-boot-logs.service")" = ../patronus-boot-logs.service ] ||
      fail "persistent boot logs are not enabled in systemd" ;;
esac
# Health supervisor (self-recovery for a box that is up but not serving).
[ -x "$R/usr/libexec/patronus/health" ] || fail "health supervisor missing"
case "${INIT:-}" in
  openrc) [ "$(readlink "$R/etc/runlevels/default/patronus-health")" = /etc/init.d/patronus-health ] || fail "health supervisor is not enabled in OpenRC" ;;
  systemd) [ "$(readlink "$R/etc/systemd/system/multi-user.target.wants/patronus-health.service")" = ../patronus-health.service ] || fail "health supervisor is not enabled in systemd" ;;
esac
# Updater (docs/UPDATE-POLICY.md "Small routers"): the script, the pick logic it needs, its service. Policy None by default: it asks nothing.
[ -x "$R/usr/libexec/patronus/patronus-update" ] && [ -s "$R/usr/libexec/patronus/update-pick.awk" ] || fail "updater (patronus-update + update-pick.awk) missing"
case "${INIT:-}" in
  openrc) [ "$(readlink "$R/etc/runlevels/default/patronus-update")" = /etc/init.d/patronus-update ] || fail "updater is not enabled in OpenRC" ;;
  systemd) [ "$(readlink "$R/etc/systemd/system/multi-user.target.wants/patronus-update.service")" = ../patronus-update.service ] || fail "updater is not enabled in systemd" ;;
esac
[ -n "${NOR_PROFILE:-}" ] || {
# Package updates (docs 14): the installer, its index reader, the binhost key and the two sources. No world list yet = it changes nothing.
[ -x "$R/usr/libexec/patronus/patronus-pkg" ] && [ -s "$R/usr/libexec/patronus/pkg-index.awk" ] && [ -s "$R/usr/share/openpgp-keys/ctg-binhost.gpg" ] || fail "package updater (patronus-pkg, pkg-index.awk, binhost key) missing"
case "$(sed -n 's/^PKG_SOURCES=//p' "$R/etc/patronus/pkg/pkg.conf" 2>/dev/null)" in *binhost.errant.solutions*ctg-binhost-mirror*) ;; *) fail "package updater: pkg.conf must name the binhost first and the GitHub mirror second" ;; esac
}
# Login message + pre-login banner: generator, banner text, profile hook, /etc/issue pointer, boot writer, dropbear started with -b.
[ -x "$R/usr/libexec/patronus/motd" ] || fail "login message generator missing"
[ "$(cat "$R/etc/issue.net" 2>/dev/null)" = "Authorized use only. Activity on this system is logged and monitored." ] || fail "pre-login banner text (/etc/issue.net) missing or wrong"
[ -f "$R/etc/profile.d/patronus-motd.sh" ] && grep -q 'profile\.d' "$R/etc/profile" || fail "login message hook missing from /etc/profile(.d)"
[ "$(readlink "$R/etc/issue")" = /run/patronus/issue ] && [ ! -s "$R/etc/motd" ] || fail "/etc/issue must point at /run/patronus/issue and /etc/motd must be empty (nothing baked)"
case "${INIT:-}" in
  openrc) [ "$(readlink "$R/etc/runlevels/default/patronus-motd")" = /etc/init.d/patronus-motd ] || fail "console issue writer is not enabled in OpenRC"
          grep -q -- '-b /etc/issue.net' "$R/etc/init.d/dropbear" || fail "dropbear is not started with -b /etc/issue.net (OpenRC)" ;;
  systemd) [ "$(readlink "$R/etc/systemd/system/multi-user.target.wants/patronus-motd.service")" = ../patronus-motd.service ] || fail "console issue writer is not enabled in systemd"
           grep -q -- '-b /etc/issue.net' "$R/etc/systemd/system/patronus-dropbear.service" || fail "dropbear is not started with -b /etc/issue.net (systemd)" ;;
esac
# Rustinion monitoring agent (fetched to /data on first start: the read-only root has no room for it).
[ -x "$R/usr/libexec/patronus/rustinion-agent" ] && [ -f "$R/usr/share/patronus/rustinion.pin" ] || fail "Rustinion agent bootstrap missing"
case "${INIT:-}" in
  openrc) [ "$(readlink "$R/etc/runlevels/default/patronus-rustinion")" = /etc/init.d/patronus-rustinion ] || fail "Rustinion agent is not enabled in OpenRC" ;;
  systemd) [ "$(readlink "$R/etc/systemd/system/multi-user.target.wants/patronus-rustinion.service")" = ../patronus-rustinion.service ] || fail "Rustinion agent is not enabled in systemd" ;;
esac
exit $bad
