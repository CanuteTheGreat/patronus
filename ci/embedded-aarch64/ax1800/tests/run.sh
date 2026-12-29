#!/bin/sh
# Host tests for the GL-AX1800 image tooling (no router, no root): `sh ci/embedded-aarch64/ax1800/tests/run.sh`.
# Needs python3; mksquashfs/unsquashfs and ubinize for the image-format cases (the builder image has them; skipped without).
#  - every script parses; OpenRC <-> systemd service parity; no udev units shipped in the systemd overlay
#  - check-rootfs.sh accepts a good root and rejects the mistakes it exists for (busybox init, no ETPhoneHome, 802.11r)
#  - the AP renderer never writes 802.11r unless asked; explicit unique BSSIDs; 5 GHz centre channels; caldata path
#  - patronus-flash check/sysupgrade and upgrade-install verify against a fake UBI: every guard fails closed, incl. the release
#    signature (unsigned, foreign key, tampered root with a re-made patronus.sha256): needs gpg + gpgv, the cases fail without them
#  - ubi-layout.py / nand-budget.sh on ubinize-made images; profile values agree with stock.pin
set -u
D=$(cd "$(dirname "$0")/.." && pwd); ROOT=$(cd "$D/../../.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/ax1800-tests.XXXX"); trap 'rm -rf "$W"' EXIT
pass=0; failn=0; skip=0
ok() { echo "PASS: $*"; pass=$((pass+1)); }
no() { echo "FAIL: $*"; failn=$((failn+1)); }
sk() { echo "SKIP: $*"; skip=$((skip+1)); }
t() { name=$1; shift; if "$@" >"$W/out" 2>&1; then ok "$name"; else no "$name"; sed 's/^/    /' "$W/out"; fi; }
tn() { name=$1; shift; if "$@" >"$W/out" 2>&1; then no "$name (expected failure)"; sed 's/^/    /' "$W/out"; else ok "$name"; fi; }
# tn_msg NAME PATTERN cmd...: must fail AND say why
tn_msg() { name=$1; pat=$2; shift 2; if "$@" >"$W/out" 2>&1; then no "$name (expected failure)"; sed 's/^/    /' "$W/out";
  elif grep -q "$pat" "$W/out"; then ok "$name"; else no "$name (failed without '$pat')"; sed 's/^/    /' "$W/out"; fi; }
O=$D/overlay

# 1. syntax + parity
for f in "$D"/*.sh "$O"/usr/libexec/patronus/* "$O"/usr/sbin/* "$O"/etc/patronus/board.sh "$O"/usr/share/udhcpc/default.script; do
  case "$(head -1 "$f")" in *bash*) t "bash -n ${f#$D/}" bash -n "$f";; *) t "sh -n ${f#$D/}" sh -n "$f";; esac
done
for f in "$D"/*.py; do t "py_compile ${f#$D/}" python3 -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" "$f"; done
for f in "$D"/overlay-openrc/etc/init.d/*; do t "openrc-run shebang ${f#$D/}" grep -q '^#!/sbin/openrc-run' "$f"; done
for p in patronus-board:patronus-network patronus-etph:patronus-etph patronus-apply:patronus-apply patronus-applyd:patronus-applyd \
         patronus-web:patronus-web sshd:patronus-sshd chronyd:chronyd patronus-syslogd:patronus-syslogd patronus-klogd:patronus-klogd; do
  t "parity ${p%%:*} (OpenRC) = ${p#*:}.service (systemd)" sh -c "[ -x '$D/overlay-openrc/etc/init.d/${p%%:*}' ] && [ -L '$D/overlay-systemd/etc/systemd/system/multi-user.target.wants/${p#*:}.service' ] && [ -f '$D/overlay-systemd/etc/systemd/system/${p#*:}.service' ]"
done
n=$(ls "$D/overlay-systemd/etc/systemd/system" | grep -c 'udev\|hwdb')
[ "$n" = 0 ] && ok "systemd overlay ships no udev/hwdb units (devtmpfs board; assemble.sh drops them)" || no "systemd overlay still has $n udev/hwdb units"
bad=$(find "$D/overlay-systemd/etc/systemd/system" -maxdepth 1 -type f -size 0)
[ -z "$bad" ] && ok "systemd masks are /dev/null links, not empty unit files" || no "empty unit files (not masks): $bad"

# 1b. the scripts the boot path runs by path must be executable in the tree (ap-coord was committed 0644 once: `ap` tests -x)
for f in "$O"/usr/libexec/patronus/*; do case "${f##*/}" in fwcheck.sh) continue;; esac
  [ -x "$f" ] && ok "executable: ${f#$D/}" || no "not executable: ${f#$D/}"; done

# 1c. every command the flash guard / installer runs on the box exists there: a busybox applet (busybox-applets.txt) or a
#     packaged tool (mtd-utils UBI tools); od was missing once and the guard refused every image on the QEMU gate
for c in od tail head tr cut mktemp sha256sum wc cmp date logger mknod pivot_root sed grep sleep tar dd mount umount cat ls \
         basename mv rm cp sync mkdir rmdir uname reboot base64 chmod printf wget awk df cksum kill; do
  grep -qx "$c" "$D/busybox-applets.txt" && ok "busybox applet for $c (flash guard/installer)" || no "no busybox applet for $c (used on the box by fwcheck.sh/upgrade-install)"; done

# 2. check-rootfs.sh
mkroot() { r=$W/root-$1; rm -rf "$r"; mkdir -p "$r/bin" "$r/sbin" "$r/usr/bin" "$r/usr/sbin" "$r/root/.ssh" "$r/etc/init.d" "$r/etc/runlevels/default" \
    "$r/usr/libexec/patronus" "$r/usr/lib/ssh" "$r/etc/pam.d" "$r/lib/security" "$r/etc/patronus" "$r/lib/firmware/ath11k/IPQ6018/hw1.0" "$r/lib/firmware/IPQ6018" "$r/lib/modules/6.12.112"
  printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\nchrony:x:980:980:chrony:/var/lib/chrony:/bin/false\n' > "$r/etc/passwd"; echo 'chrony:x:980:' > "$r/etc/group"; echo 'root:*:1::::::' > "$r/etc/shadow"; echo 'sshd:x:22:22:sshd:/run/sshd:/bin/false' >> "$r/etc/passwd"
  echo "ssh-ed25519 AAAA test" > "$r/root/.ssh/authorized_keys"; echo "http 80/tcp" > "$r/etc/services"
  : > "$r/bin/busybox"; chmod +x "$r/bin/busybox"; ln -s busybox "$r/bin/sh"
  for f in usr/sbin/patronus-flash usr/libexec/patronus/fwcheck.sh usr/libexec/patronus/upgrade-install usr/libexec/patronus/ubi-data usr/sbin/patronus-init usr/libexec/patronus/early \
           usr/libexec/patronus/ath11k-caldata usr/libexec/patronus/ap usr/libexec/patronus/ap-boot usr/libexec/patronus/config-guard usr/libexec/patronus/board-network etc/pam.d/patronus lib/security/pam_unix.so \
           usr/sbin/hostapd usr/sbin/sshd usr/lib/ssh/sshd-session usr/lib/ssh/sshd-auth usr/lib/ssh/sftp-server usr/bin/ssh-keygen usr/bin/dropbearconvert usr/bin/patronus-cli lib/firmware/ath11k/IPQ6018/hw1.0/board-2.bin lib/firmware/IPQ6018/q6_fw.mdt \
           lib/firmware/IPQ6018/m3_fw.mdt lib/firmware/regulatory.db usr/libexec/patronus/etph-run usr/libexec/patronus/ap-guest usr/libexec/patronus/ap-coord usr/libexec/patronus/ap-steer usr/libexec/patronus/ap-chan usr/libexec/patronus/ap-event usr/libexec/patronus/wifi-guard usr/libexec/patronus/ap-addr \
           usr/libexec/patronus/leds usr/libexec/patronus/restart-schedule usr/libexec/patronus/scheduled-restart usr/bin/gpgv usr/bin/ssl_client usr/libexec/patronus/accounts-sync \
           usr/sbin/patronus-guard usr/bin/fw_printenv etc/patronus/boot-guard.board etc/patronus/boot-guard.conf; do : > "$r/$f"; chmod +x "$r/$f"; done
  ln -s fw_printenv "$r/usr/bin/fw_setenv"
  ln -s patronus-cli "$r/usr/bin/patronus-web"; cp "$O/etc/patronus/board.sh" "$O/etc/patronus/embedded.env" "$r/etc/patronus/"
  cp "$O/usr/libexec/patronus/early" "$O/usr/libexec/patronus/ath11k-caldata" "$r/usr/libexec/patronus/"
  for b in ubinfo ubimkvol ubirmvol ubirsvol ubiupdatevol ubiblock iw ip sha256sum pivot_root; do ln -s /bin/busybox "$r/usr/sbin/$b"; done
  echo x > "$r/lib/modules/6.12.112/modules.dep"; for m in ath11k_ahb qca-nss-dp qca-ssdk mac80211 cfg80211 nf_tables nfnetlink_log nft_reject_inet nf_conntrack; do : > "$r/lib/modules/6.12.112/$m.ko"; done
  # the rebuilt ath11k (wifi-kmods, docs 12.20): carries the airtime queue limit series' debugfs text
  printf 'x\nPending Tx MSDUs:\n' > "$r/lib/modules/6.12.112/ath11k.ko"; mkdir -p "$r/usr/share/patronus"; echo TAG=test > "$r/usr/share/patronus/wifi-kmods.manifest"
  printf "patronus-xbss\npatronus_authfail_max\n" > "$r/usr/sbin/hostapd"
  printf '\177ELF' > "$r/usr/sbin/etphonehome"; chmod +x "$r/usr/sbin/etphonehome"
  # SSH: the image's real config files + a fleet CA drop-in (what assemble.sh installs from FLEET_SSH_DIR) + an ELF sshd
  mkdir -p "$r/etc/ssh/sshd_config.d" "$r/etc/ctg-ssh-ca" "$r/usr/share/patronus"; cp "$O/etc/ssh/sshd_config" "$r/etc/ssh/"; cp "$O/etc/ssh/sshd_config.d/10-patronus-embedded.conf" "$r/etc/ssh/sshd_config.d/"
  cp "$O/etc/patronus/health.conf" "$r/etc/patronus/"; cp "$O/usr/share/patronus/sshd_config.safe" "$r/usr/share/patronus/"; cp "$O/usr/libexec/patronus/sshd-run" "$r/usr/libexec/patronus/"
  printf 'TrustedUserCAKeys /etc/ctg-ssh-ca/user_ca.pub\n' > "$r/etc/ssh/sshd_config.d/30-ctg-user-ca.conf"; echo "ssh-ed25519 AAAA ca" > "$r/etc/ctg-ssh-ca/user_ca.pub"
  printf '\177ELF' > "$r/usr/sbin/sshd"
  echo INIT=openrc > "$r/etc/patronus-init"; echo FEATURES=nftables,cli,wifi-ap,web-multicall,vpn-wireguard,ntp-server,syslog > "$r/etc/patronus-release"
  : > "$r/lib/modules/6.12.112/wireguard.ko"; : > "$r/lib/modules/6.12.112/nft_meta_bridge.ko"; : > "$r/lib/modules/6.12.112/nf_conntrack_bridge.ko"; mkdir -p "$r/etc/modules.d" "$r/etc/chrony"; echo wireguard > "$r/etc/modules.d/wireguard"
  for b in usr/bin/wg usr/sbin/chronyd usr/libexec/patronus/syslogd; do : > "$r/$b"; chmod +x "$r/$b"; done; cp "$O/etc/chrony/chrony.conf" "$r/etc/chrony/"; ln -s /usr/sbin/patronus-init "$r/sbin/init"
  mkdir -p "$r/usr/share/openpgp-keys"; echo k > "$r/usr/share/openpgp-keys/errantsolutions.gpg"; : > "$r/usr/bin/gpgv"; chmod +x "$r/usr/bin/gpgv"
  for b in openrc-init openrc-run supervise-daemon; do : > "$r/sbin/$b"; chmod +x "$r/sbin/$b"; done
  printf '#!/bin/sh\nexec /sbin/openrc-shutdown -r now "$@"\n' > "$r/sbin/reboot"; chmod +x "$r/sbin/reboot"
  for s in patronus-board patronus-apply patronus-applyd patronus-web sshd patronus-etph chronyd patronus-crond; do : > "$r/etc/init.d/$s"; chmod +x "$r/etc/init.d/$s"; done
  cp "$D/overlay-openrc/etc/init.d/patronus-syslogd" "$r/etc/init.d/"; cp "$O/etc/mdev.conf" "$r/etc/"
  sh "$D/../../embedded-common/install-boot-logs" "$r" openrc
  sh "$D/../../embedded-common/install-health" "$r" openrc; sh "$D/../../embedded-common/install-update" "$r" openrc; sh "$D/../../embedded-common/install-pkg" "$r" ax1800 aarch64-unknown-linux-musl arm64-ax1800
  sh "$D/../../embedded-common/install-motd" "$r" openrc
  sh "$D/../../embedded-common/install-rustinion" "$r" openrc
  ln -s /etc/init.d/patronus-etph "$r/etc/runlevels/default/patronus-etph"; echo "$r"; }
CR="env PATH=/usr/bin:/bin:/usr/sbin:/sbin sh $D/check-rootfs.sh"   # readelf check runs only where binutils exist; fake roots have no ELFs
t "check-rootfs: good OpenRC root" $CR "$(mkroot good)"
r=$(mkroot logsoff); rm "$r/etc/runlevels/default/patronus-boot-logs"
tn_msg "check-rootfs: rejects volatile-only system logs" "persistent boot logs are not enabled" $CR "$r"
r=$(mkroot nohealth); rm "$r/etc/runlevels/default/patronus-health"
tn_msg "check-rootfs: rejects an image without the health supervisor" "health supervisor is not enabled" $CR "$r"
r=$(mkroot bbinit); echo INIT=busybox > "$r/etc/patronus-init"; tn "check-rootfs: rejects busybox init (not a variant)" $CR "$r"
r=$(mkroot dropb); : > "$r/usr/sbin/dropbear"; tn_msg "check-rootfs: rejects dropbear in the image (every tier runs OpenSSH)" 'dropbear is still in the image' $CR "$r"
r=$(mkroot noca); rm "$r/etc/ssh/sshd_config.d/30-ctg-user-ca.conf"; tn_msg "check-rootfs: rejects an image that cannot honour the SSH CA" 'TrustedUserCAKeys' $CR "$r"
NO_SSH_CA=1 t "check-rootfs: NO_SSH_CA=1 builds one without the CA on purpose" $CR "$r"
r=$(mkroot cafile); rm "$r/etc/ctg-ssh-ca/user_ca.pub"; tn_msg "check-rootfs: rejects a CA drop-in whose key file is missing" 'is not in the image' $CR "$r"
r=$(mkroot rootpw); sed -i 's/PermitRootLogin prohibit-password/PermitRootLogin yes/' "$r/etc/ssh/sshd_config.d/10-patronus-embedded.conf"; tn_msg "check-rootfs: rejects password root ssh" 'key-only' $CR "$r"
r=$(mkroot lockedroot); echo 'root:!:1::::::' > "$r/etc/shadow"; tn_msg "check-rootfs: rejects a locked root (sshd without PAM refuses it)" 'locked' $CR "$r"
r=$(mkroot nosshhealth); echo 'HEALTH_TCP="22:dropbear"' > "$r/etc/patronus/health.conf"; tn_msg "check-rootfs: rejects a health supervisor that watches a service the image lacks" 'health supervisor must watch' $CR "$r"
r=$(mkroot noinc); sed -i '/^Include/d' "$r/etc/ssh/sshd_config"; tn_msg "check-rootfs: rejects sshd_config without the drop-in Include" 'Include' $CR "$r"
r=$(mkroot noetph); rm "$r/etc/runlevels/default/patronus-etph"; tn "check-rootfs: rejects ETPhoneHome not enabled" $CR "$r"
r=$(mkroot noetphbin); rm "$r/usr/sbin/etphonehome"; tn "check-rootfs: rejects a missing ETPhoneHome binary" $CR "$r"
r=$(mkroot ft); printf 'AP_SSIDS=m\nSSID_m=x KEY_m=yyyyyyyy\nFT_m=1\n' > "$r/etc/patronus/ap.env"; t "check-rootfs: a unit's ap.env may opt in to 802.11r per network (Patronus hostapd)" $CR "$r"
r=$(mkroot ftboard); echo 'FT_m=1' >> "$r/etc/patronus/board.sh"; tn "check-rootfs: rejects 802.11r on by default (board.sh)" $CR "$r"
r=$(mkroot dhcp); : > "$r/etc/init.d/dnsmasq"; ln -s /etc/init.d/dnsmasq "$r/etc/runlevels/default/dnsmasq"; tn "check-rootfs: rejects a DHCP server on the AP" $CR "$r"
r=$(mkroot rocal); sed -i 's#CALDATA_OUT:-/run/#CALDATA_OUT:-/lib/#' "$r/usr/libexec/patronus/ath11k-caldata"; tn "check-rootfs: rejects caldata written to the read-only root" $CR "$r"
r=$(mkroot rmmod); echo 'rmmod ath11k_ahb' >> "$r/usr/libexec/patronus/early"; tn "check-rootfs: rejects an early boot that unloads ath11k" $CR "$r"
r=$(mkroot stockath); : > "$r/lib/modules/6.12.112/ath11k.ko"; tn "check-rootfs: rejects OpenWrt's stock ath11k (no airtime queue limit)" $CR "$r"
WIFI_KMODS=stock t "check-rootfs: WIFI_KMODS=stock builds the stock modules on purpose" $CR "$r"
r=$(mkroot noupg); rm "$r/usr/libexec/patronus/upgrade-install"; tn "check-rootfs: rejects an image without the upgrade installer" $CR "$r"
r=$(mkroot nogpgv); rm "$r/usr/bin/gpgv"; tn "check-rootfs: rejects an image without gpgv (release signatures could not be checked)" $CR "$r"
r=$(mkroot nokey); rm "$r/usr/share/openpgp-keys/errantsolutions.gpg"; tn "check-rootfs: rejects an image without the release keyring" $CR "$r"
r=$(mkroot norole); sed -i '/^PATRONUS_DEVICE_ROLE=/d' "$r/etc/patronus/embedded.env"; tn "check-rootfs: rejects an AP image whose web UI does not know it is an AP" $CR "$r"
r=$(mkroot noauth); sed -i '/^PATRONUS_AUTH_BACKEND=/d' "$r/etc/patronus/embedded.env"; tn "check-rootfs: rejects an image whose web login would go through musl pam_unix (no yescrypt)" $CR "$r"
r=$(mkroot noacc); rm "$r/usr/libexec/patronus/accounts-sync"; tn "check-rootfs: rejects an image without accounts-sync" $CR "$r"
r=$(mkroot accnoearly); mkdir -p "$r/usr/share/patronus/accounts.d/u"; echo "u:x:1:1::/h:/bin/sh" > "$r/usr/share/patronus/accounts.d/u/passwd"; sed -i "/accounts-sync/d" "$r/usr/libexec/patronus/early"; tn "check-rootfs: rejects accounts that early boot never applies" $CR "$r"
r=$(mkroot nowg); rm "$r/usr/bin/wg"; tn_msg "check-rootfs: vpn-wireguard build without wg is refused" 'no /usr/bin/wg' $CR "$r"
r=$(mkroot nowgko); rm "$r/lib/modules/6.12.112/wireguard.ko"; tn_msg "check-rootfs: vpn-wireguard build without wireguard.ko is refused" 'wireguard.ko missing' $CR "$r"
r=$(mkroot nowgload); rm "$r/etc/modules.d/wireguard"; tn_msg "check-rootfs: vpn-wireguard build that does not load the module at boot is refused" 'not loaded at boot' $CR "$r"
r=$(mkroot nobrko); rm "$r/lib/modules/6.12.112/nft_meta_bridge.ko"; tn_msg "check-rootfs: a wifi-ap build without the nftables bridge modules is refused" 'nft_meta_bridge.ko missing' $CR "$r"
r=$(mkroot wgoff); rm "$r/usr/bin/wg" "$r/lib/modules/6.12.112/wireguard.ko"; echo FEATURES=nftables,cli,web-multicall > "$r/etc/patronus-release"; t "check-rootfs: a build without vpn-wireguard needs no wg" $CR "$r"
r=$(mkroot nochrony); rm "$r/usr/sbin/chronyd"; tn_msg "check-rootfs: rejects an image without chronyd (no clock)" 'no /usr/sbin/chronyd' $CR "$r"
r=$(mkroot nochronyuser); sed -i '/^chrony:/d' "$r/etc/passwd"; tn_msg "check-rootfs: rejects an image without the chrony user" 'no chrony user' $CR "$r"
r=$(mkroot bbntpd); ln -s /bin/busybox "$r/bin/ntpd"; tn_msg "check-rootfs: rejects a second NTP daemon (busybox ntpd)" 'busybox ntpd is linked' $CR "$r"
r=$(mkroot nochronysvc); rm "$r/etc/init.d/chronyd"; tn_msg "check-rootfs: rejects an OpenRC image without the chronyd service" 'no /etc/init.d/chronyd' $CR "$r"
r=$(mkroot nosyslogd); rm "$r/usr/libexec/patronus/syslogd"; tn_msg "check-rootfs: syslog build without the syslogd launcher is refused" 'no /usr/libexec/patronus/syslogd' $CR "$r"
r=$(mkroot syslogbare); echo 'command=/bin/syslogd' > "$r/etc/init.d/patronus-syslogd"; tn_msg "check-rootfs: syslog build whose logger ignores the collectors is refused" 'does not run the launcher' $CR "$r"
r=$(mkroot nomdev); rm "$r/etc/mdev.conf"; tn_msg "check-rootfs: rejects an image whose /dev/null and /dev/urandom would be root-only" 'mdev.conf' $CR "$r"
r=$(mkroot stockhostapd); : > "$r/usr/sbin/hostapd"; tn_msg "check-rootfs: rejects stock hostapd (no synchronous cross-BSS removal)" 'not the Patronus build' $CR "$r"
r=$(mkroot oldhostapd); echo patronus-xbss > "$r/usr/sbin/hostapd"; tn_msg "check-rootfs: rejects a Patronus hostapd without the authentication backoff (rendered configs would be refused)" 'no patronus_authfail' $CR "$r"
r=$(mkroot steer644); chmod 644 "$r/usr/libexec/patronus/ap-steer"; tn_msg "check-rootfs: rejects a non-executable ap-steer (ap would skip it silently)" 'ap-steer is not executable' $CR "$r"
r=$(mkroot chan644); chmod 644 "$r/usr/libexec/patronus/ap-chan"; tn_msg "check-rootfs: rejects a non-executable ap-chan (ap-coord would skip it silently)" 'ap-chan is not executable' $CR "$r"
r=$(mkroot nofeat); : > "$r/etc/patronus-release"; tn_msg "check-rootfs: rejects an image that does not record its features" 'no FEATURES= line' $CR "$r"

# 3. AP renderer (the real script, `ap render`, against a fake sysfs). The fake radios have the board's MAC shape: the
#    5 GHz phy MAC is odd and the 2.4 GHz phy MAC is the 5 GHz one - 1 (hostapd's automatic addressing broke on both).
A=$W/ap; mkdir -p "$A/sys/phy0" "$A/sys/phy1"; echo 94:00:5e:10:20:d7 > "$A/sys/phy0/macaddress"; echo 94:00:5e:10:20:d6 > "$A/sys/phy1/macaddress"
# aprender NAME 'ap.env lines': renders into $A/NAME (ap5.conf, ap24.conf)
aprender() { printf '. %s\n%s\n' "$O/etc/patronus/board.sh" "$2" > "$A/board-$1.sh"; rm -rf "$A/$1"
  AP_BOARD=$A/board-$1.sh AP_RENDER_OUT=$A/$1 AP_SYSFS=$A/sys AP_PHY5=phy0 AP_PHY24=phy1 sh "$O/usr/libexec/patronus/ap" render >"$A/$1.out" 2>&1; }
TWO='AP_SSIDS="m g"
SSID_m=Example KEY_m=examplekey SEC_m=wpa2+3
SSID_g=Guest KEY_g=guestkey99'
aprender ft0 "AP_SSIDS=m
SSID_m=Example KEY_m=examplekey SEC_m=wpa2+3"
if [ -s "$A/ft0/ap5.conf" ] && ! grep -q 'ieee80211r\|mobility_domain\|FT-PSK' "$A/ft0/ap5.conf"; then ok "ap: no 802.11r by default"; else no "ap: 802.11r rendered by default (or render failed)"; cat "$A/ft0.out"; fi
aprender ft1 "AP_SSIDS='m g'
SSID_m=Example KEY_m=examplekey
SSID_g=Other KEY_g=otherkey99
FT_g=1"
# per network: the g BSS (second in the file) gets FT, the m BSS does not
ftm=$(awk '/^ssid=Example$/{x=1} /^ssid=Other$/{x=0} x && /^(wpa_key_mgmt|mobility_domain)=/' "$A/ft1/ap5.conf" 2>/dev/null | tr '\n' ' ')
ftg=$(awk '/^ssid=Other$/{x=1} /^ssid=Example$/{x=0} x && /^(wpa_key_mgmt|mobility_domain)=/' "$A/ft1/ap5.conf" 2>/dev/null | tr '\n' ' ')
[ "$ftm" = "wpa_key_mgmt=WPA-PSK " ] && [ "$ftg" = "wpa_key_mgmt=WPA-PSK FT-PSK mobility_domain=4f57 " ] && ! grep -q '^ieee80211r' "$A/ft1/ap5.conf" \
  && ok "ap: 802.11r per network (FT_g=1: FT-PSK next to WPA-PSK + mobility domain on g only), no OpenWrt-only ieee80211r key" \
  || { no "ap: per-network 802.11r render (m: '$ftm' g: '$ftg')"; cat "$A/ft1.out"; }
aprender ft3 "AP_SSIDS=m
SSID_m=Example KEY_m=examplepw1 SEC_m=wpa3
FT_m=1"
! grep -q 'FT-\|mobility_domain' "$A/ft3/ap5.conf" 2>/dev/null && [ -s "$A/ft3/ap5.conf" ] && ok "ap: no 802.11r on a WPA3-only network even with FT_<id>=1" || no "ap: FT rendered on WPA3-only"
# BSSIDs: one per BSS, explicit, unique across both radios, first BSS = the radio's MAC, the rest locally administered
aprender two "$TWO
AP_CHAN5=149 AP_CHAN24=6"
b5=$(sed -n 's/^bssid=//p' "$A/two/ap5.conf" 2>/dev/null); b24=$(sed -n 's/^bssid=//p' "$A/two/ap24.conf" 2>/dev/null)
[ "$(echo "$b5" | wc -l)" = 2 ] && [ "$(echo "$b24" | wc -l)" = 2 ] && [ "$(grep -c '^ssid=' "$A/two/ap5.conf")" = 2 ] \
  && ok "ap: every BSS on both radios has an explicit bssid= (2 SSIDs x 2 bands)" || { no "ap: bssid lines missing: 5=[$b5] 24=[$b24]"; cat "$A/two.out"; }
all="$b5
$b24"
[ "$(echo "$all" | sort -u | wc -l)" = 4 ] && ok "ap: the four BSSIDs are unique across radios" || no "ap: duplicate BSSIDs: $(echo $all)"
[ "$(echo "$b5" | head -1)" = 94:00:5e:10:20:d7 ] && [ "$(echo "$b24" | head -1)" = 94:00:5e:10:20:d6 ] && ok "ap: first BSS of each radio = the radio's own MAC" \
  || no "ap: first BSSIDs are not the phy MACs: $(echo $all)"
la=1; for x in $(echo "$b5" | sed 1d) $(echo "$b24" | sed 1d); do [ $(( 0x${x%%:*} & 2 )) = 2 ] || la=0; [ "${x#*:}" = 00:5e:10:20:d7 ] || [ "${x#*:}" = 00:5e:10:20:d6 ] || la=0; done
[ $la = 1 ] && ok "ap: further BSSIDs are locally administered variants of their radio's MAC" || no "ap: further BSSIDs not LA variants: $(echo $all)"
# hostapd's own rule for the old (automatic) case must no longer apply: no BSS may sit on the other radio's MAC
case " $(echo $b24) " in *" 94:00:5e:10:20:d7 "*) no "ap: a 2.4 GHz BSS uses the 5 GHz radio's MAC";; *) ok "ap: no 2.4 GHz BSS on the 5 GHz radio's MAC";; esac
# three SSIDs: still unique
aprender three "AP_SSIDS=\"a b c\"
SSID_a=A KEY_a=aaaaaaaa
SSID_b=B KEY_b=bbbbbbbb
SSID_c=C KEY_c=cccccccc"
n=$(cat "$A/three/ap5.conf" "$A/three/ap24.conf" 2>/dev/null | sed -n 's/^bssid=//p' | sort -u | wc -l)
[ "$n" = 6 ] && ok "ap: 3 SSIDs -> 6 unique BSSIDs" || no "ap: 3 SSIDs gave $n unique BSSIDs"
# 5 GHz channel plan: fixed channel at 80 MHz writes the centre channel and the HT40 direction; auto leaves them out
seg() { sed -n "s/^$2=//p" "$A/$1/ap5.conf" 2>/dev/null | head -1; }
for c in 36:42:+ 40:42:- 44:42:+ 48:42:- 52:58:+ 100:106:+ 116:122:+ 132:138:+ 149:155:+ 153:155:- 157:155:+ 161:155:- 165:171:+; do
  ch=${c%%:*}; r=${c#*:}; want=${r%:*}; dir=${r#*:}
  aprender c$ch "$TWO
AP_CHAN5=$ch AP_HT5=80 AP_HE=1"
  [ "$(seg c$ch vht_oper_centr_freq_seg0_idx)" = $want ] && [ "$(seg c$ch he_oper_centr_freq_seg0_idx)" = $want ] && [ "$(seg c$ch vht_oper_chwidth)" = 1 ] \
    && case "$(seg c$ch ht_capab)" in "[HT40$dir][LDPC]"*) true;; *) false;; esac && [ "$(seg c$ch channel)" = $ch ] \
    && ok "ap: 5 GHz ch $ch / 80 MHz -> centre $want, HT40$dir" || { no "ap: ch $ch / 80 MHz: seg0=$(seg c$ch vht_oper_centr_freq_seg0_idx) he=$(seg c$ch he_oper_centr_freq_seg0_idx) ht=$(seg c$ch ht_capab)"; cat "$A/c$ch.out"; }
done
for c in 36:38:+ 40:38:- 149:151:+ 153:151:-; do
  ch=${c%%:*}; r=${c#*:}; want=${r%:*}; dir=${r#*:}
  aprender w$ch "$TWO
AP_CHAN5=$ch AP_HT5=40"
  [ "$(seg w$ch vht_oper_centr_freq_seg0_idx)" = $want ] && [ "$(seg w$ch vht_oper_chwidth)" = 0 ] \
    && case "$(seg w$ch ht_capab)" in "[HT40$dir][LDPC]"*) true;; *) false;; esac \
    && ok "ap: 5 GHz ch $ch / 40 MHz -> centre $want, HT40$dir" || no "ap: ch $ch / 40 MHz: seg0=$(seg w$ch vht_oper_centr_freq_seg0_idx) ht=$(seg w$ch ht_capab)"
done
aprender auto "$TWO
AP_CHAN5=auto AP_HT5=80"
[ "$(seg auto channel)" = 0 ] && ! grep -q 'centr_freq_seg0_idx' "$A/auto/ap5.conf" && [ "$(seg auto vht_oper_chwidth)" = 1 ] \
  && ok "ap: 5 GHz auto (ACS) at 80 MHz leaves the centre channel to hostapd" || no "ap: ACS config wrong: $(grep -E 'channel|centr|chwidth' "$A/auto/ap5.conf" | tr '\n' ' ')"
# channel plan defaults: no channel in ap.env = ACS on both radios, 2.4 GHz only among 1/6/11, 5 GHz without DFS
s24() { sed -n "s/^$2=//p" "$A/$1/ap24.conf" 2>/dev/null | head -1; }
aprender dflt "$TWO"
if [ "$(seg dflt channel)" = 0 ] && [ "$(s24 dflt channel)" = 0 ] && [ "$(s24 dflt chanlist)" = "1 6 11" ] && [ "$(seg dflt chanlist)" = "36 40 44 48 149 153 157 161" ] \
  && [ "$(seg dflt acs_exclude_dfs)" = 1 ] && [ -z "$(s24 dflt acs_exclude_dfs)" ] && [ "$(seg dflt acs_num_scans)" = 5 ] && [ "$(s24 dflt acs_num_scans)" = 5 ]; then
  ok "ap: default channel plan = ACS on both radios (2.4 GHz among 1/6/11, 5 GHz 80 MHz blocks 36-48/149-161: no DFS, no 165-177, 5 survey rounds)"
else no "ap: default channel plan: $(grep -hE '^(channel|chanlist|acs_)' "$A/dflt/ap5.conf" "$A/dflt/ap24.conf" | tr '\n' ' ')"; cat "$A/dflt.out"; fi
aprender dfs "$TWO
AP_DFS=1 AP_CHANLIST5=\"36 40 44 48 52 56 60 150\" AP_CHANLIST24= AP_ACS_SCANS=3"
[ "$(seg dfs acs_exclude_dfs)" = 0 ] && [ "$(seg dfs chanlist)" = "36 40 44 48" ] && grep -q 'AP_CHANLIST5: 150 is not a channel' "$A/dfs.out" \
  && [ -z "$(s24 dfs chanlist)" ] && [ "$(seg dfs acs_num_scans)" = 3 ] \
  && ok "ap: AP_DFS=1 lets ACS use DFS channels; AP_CHANLIST5 keeps valid channels only; empty 2.4 list = all; AP_ACS_SCANS" \
  || { no "ap: DFS/chanlist: $(grep -hE '^(chanlist|acs_)' "$A/dfs/ap5.conf" "$A/dfs/ap24.conf" | tr '\n' ' ')"; cat "$A/dfs.out"; }
# hostapd's ACS checks only the primary against chanlist: at 80 MHz a lone 165 would run 165-177 (U-NII-4), and an
# incomplete block (52-60 without 64) would run on 64 too; only primaries whose whole block is allowed are offered
aprender dfsall "$TWO
AP_DFS=1"
[ "$(seg dfsall chanlist)" = "36 40 44 48 52 56 60 64 100 104 108 112 116 120 124 128 132 136 140 144 149 153 157 161" ] \
  && ok "ap: AP_DFS=1 + empty list = every non-U-NII-4 80 MHz block incl. DFS" || no "ap: DFS default list: $(seg dfsall chanlist)"
aprender unii4 "$TWO
AP_UNII4=1"
[ "$(seg unii4 chanlist)" = "36 40 44 48 149 153 157 161 165 169 173 177" ] && ok "ap: AP_UNII4=1 adds the 165-177 block" || no "ap: U-NII-4: $(seg unii4 chanlist)"
aprender w40 "$TWO
AP_HT5=40 AP_CHANLIST5=\"36 40 44 157 161 165\""
[ "$(seg w40 chanlist)" = "36 40 157 161" ] && ok "ap: 40 MHz: only channels whose pair is allowed (44 without 48, 165 without 169 dropped)" || no "ap: 40 MHz list: $(seg w40 chanlist)"
aprender w20 "$TWO
AP_HT5=20"
[ "$(seg w20 chanlist)" = "36 40 44 48 149 153 157 161 165" ] && ok "ap: 20 MHz default list includes 165" || no "ap: 20 MHz list: $(seg w20 chanlist)"
aprender fixed "$TWO
AP_CHAN5=149 AP_CHAN24=6"
! grep -qE '^(acs_|chanlist=)' "$A/fixed/ap5.conf" "$A/fixed/ap24.conf" && ok "ap: a fixed channel writes no ACS settings" || no "ap: ACS lines with fixed channels"

# 3a. channel coordination between access points (docs 12.17): ap-coord parse/busy/plan/check and the ACS list in the render
CO=$O/usr/libexec/patronus/ap-coord; FX=$D/tests/fixtures/scan-coord.txt
printf '. %s\nAP_SSIDS="m g"\nSSID_m="Plat 9" KEY_m=examplekey\nSSID_g=Hogs KEY_g=guestkey99\n' "$O/etc/patronus/board.sh" > "$A/co-board.sh"
co() { AP_BOARD=${CB:-$A/co-board.sh} AP_RENDER_OUT=$A/co sh "$CO" "$@"; }
mkdir -p "$A/co"
[ "$(co parse < "$FX" | head -1)" = "06:aa:bb:cc:11:11 5180 -48 above 80 42 Plat_9" ] \
  && ok "ap-coord: parses iw scan output (primary frequency, signal, HT offset, VHT width + centre, SSID)" || no "ap-coord parse: $(co parse < "$FX" | head -2)"
[ "$(co parse < "$FX" | sed -n 6p)" = "12:11:22:33:44:55 5805 -50 none 20 0 -" ] \
  && ok "ap-coord: a 20 MHz BSS without VHT, a hidden SSID is '-'" || no "ap-coord parse hidden: $(co parse < "$FX" | sed -n 6p)"
[ "$(co parse < "$FX" | co covered | head -1)" = "06:aa:bb:cc:11:11 36 40 44 48" ] && ok "ap-coord: an 80 MHz BSS covers its four 20 MHz channels" || no "ap-coord covered: $(co parse < "$FX" | co covered | head -1)"
b5=$(co parse < "$FX" | co busy 5); [ "$b5" = "36 40 44 48" ] \
  && ok "ap-coord: peers = BSSes with this unit's SSIDs; other networks, 2.4 GHz entries and peers weaker than -90 dBm are ignored" || no "ap-coord busy 5: $b5"
b24=$(co parse < "$FX" | co busy 24); [ "$b24" = "2 3 4 5 6 7 8 9 10" ] && ok "ap-coord: a 2.4 GHz peer on channel 6 overlaps channels 2-10" || no "ap-coord busy 24: $b24"
printf '. %s\nAP_SSIDS="m g"\nSSID_m="Plat 9" KEY_m=examplekey\nSSID_g=Hogs KEY_g=guestkey99\nAP_COORD_PEERS="ff:11:22:33:44:55"\n' "$O/etc/patronus/board.sh" > "$A/co-board-peers.sh"
b5h=$(co parse < "$FX" | CB=$A/co-board-peers.sh co busy 5); [ "$b5h" = "36 40 44 48 161" ] \
  && ok "ap-coord: AP_COORD_PEERS names a unit by any of its BSSIDs (a hidden-SSID peer) and adds its channels" || no "ap-coord peers: $b5h"
aprender co1 "$TWO"
echo "36 40 44 48" > "$A/co1/coord-5"; aprender_keep() { AP_BOARD=$A/board-$1.sh AP_RENDER_OUT=$A/$1 AP_SYSFS=$A/sys AP_PHY5=phy0 AP_PHY24=phy1 sh "$O/usr/libexec/patronus/ap" render >"$A/$1.out" 2>&1; }
aprender_keep co1
[ "$(seg co1 chanlist)" = "149 153 157 161" ] && grep -q 'left out of the ACS list' "$A/co1.out" \
  && ok "ap: the 5 GHz ACS list drops the block another unit is on (36-48) and keeps 149-161" || no "ap: coordinated 5 GHz list: $(seg co1 chanlist)"; cat "$A/co1.out" | sed 's/^/    /' | grep -v 'left out' | head -3
printf '36 40 44 48 149 153 157 161\n' > "$A/co1/coord-5"; aprender_keep co1
[ "$(seg co1 chanlist)" = "36 40 44 48 149 153 157 161" ] && grep -q 'ACS decides alone' "$A/co1.out" \
  && ok "ap: when every block overlaps another unit the list is left alone (ACS decides)" || no "ap: no free block: $(seg co1 chanlist)"
printf '1 2 3 4 5 6 7 8 9\n' > "$A/co1/coord-24"; echo "36 40 44 48" > "$A/co1/coord-5"; aprender_keep co1
[ "$(s24 co1 chanlist)" = "11" ] && ok "ap: the 2.4 GHz list (1 6 11) loses 1 and 6 next to a unit on channel 4/5" || no "ap: 2.4 GHz coordinated: $(s24 co1 chanlist)"
printf '. %s\nAP_COORD5=0 AP_COORD24=0\n' "$O/etc/patronus/board.sh" > "$A/board-co2.sh"; mkdir -p "$A/co2"; echo "36 40 44 48" > "$A/co2/coord-5"
AP_BOARD=$A/board-co2.sh AP_RENDER_OUT=$A/co2 AP_SYSFS=$A/sys AP_PHY5=phy0 AP_PHY24=phy1 sh "$O/usr/libexec/patronus/ap" render > "$A/co2.out" 2>&1
printf 'AP_SSIDS="m"\nSSID_m=Example KEY_m=examplekey\n' >> "$A/board-co2.sh"; AP_BOARD=$A/board-co2.sh AP_RENDER_OUT=$A/co2 AP_SYSFS=$A/sys AP_PHY5=phy0 AP_PHY24=phy1 sh "$O/usr/libexec/patronus/ap" render > "$A/co2.out" 2>&1
[ "$(seg co2 chanlist)" = "36 40 44 48 149 153 157 161" ] && ok "ap: AP_COORD5=0 switches the coordination off per band" || no "ap: AP_COORD5=0: $(seg co2 chanlist)"
# plan from a canned scan
rm -f "$A/co/coord-5" "$A/co/coord-24"
AP_COORD_SCAN_FILE=$FX co plan 5 phy0 > "$A/co-plan.out" 2>&1; [ "$(cat "$A/co/coord-5" 2>/dev/null)" = "36 40 44 48" ] && ok "ap-coord plan 5: writes the peers' channels for the renderer" || { no "ap-coord plan: $(cat "$A/co/coord-5" 2>&1)"; cat "$A/co-plan.out"; }
AP_COORD_SCAN_FILE=/dev/null co plan 5 phy0 > "$A/co-plan.out" 2>&1; [ ! -e "$A/co/coord-5" ] && ok "ap-coord plan 5: nobody heard = no file (a stale plan is removed)" || no "ap-coord plan left a stale file"
printf '. %s\nAP_CHAN5=149\n' "$O/etc/patronus/board.sh" > "$A/co-board-fixed.sh"
CB=$A/co-board-fixed.sh AP_COORD_SCAN_FILE=$FX co plan 5 phy0 > /dev/null 2>&1; [ ! -e "$A/co/coord-5" ] && ok "ap-coord plan: a fixed channel is not planned" || no "ap-coord plan wrote for a fixed channel"
# check: who moves. Own radio = 5 GHz ACS on 44/80 (36-48), the peer BSSes 06:aa:bb:cc:11:11 / 0a:aa:bb:cc:11:11 (key aa:bb:cc:11:11)
fakeap=$A/fake-ap; printf '#!/bin/sh\necho "$@" >> %s/fake-ap.log\n' "$A" > "$fakeap"; chmod +x "$fakeap"
printf 'state=ENABLED\nfreq=5220\nsecondary_channel=-1\nvht_oper_chwidth=1\nvht_oper_centr_freq_seg0_idx=42\n' > "$A/co-status"
cocheck() { # OWN-PHY-MAC -> runs `check 5` with the fixture scan; prints restart log
  rm -f "$A/fake-ap.log"; [ -n "${KEEPST:-}" ] || rm -f "$A"/co3/patronus-ap-coord-restart-*; mkdir -p "$A/co3"; printf 'channel=0\ninterface=wl5-m\nbssid=%s\n' "$1" > "$A/co3/ap5.conf"
  AP_COORD_NOW=${AP_COORD_NOW:-03} AP_COORD_STATE=$A/co3 AP_BOARD=$A/co-board.sh AP_RENDER_OUT=$A/co3 AP_COORD_AP=$fakeap AP_COORD_SCAN_FILE=$FX AP_COORD_STATUS_FILE=$A/co-status sh "$CO" check 5 "${2:-}" > "$A/co-check.out" 2>&1; cat "$A/fake-ap.log" 2>/dev/null; }
r=$(cocheck 02:cc:00:00:00:99 now); [ "$r" = "restart-band 5" ] && ok "ap-coord check: overlapping the unit with the lower key -> this (higher) unit restarts its 5 GHz radio" || { no "ap-coord check (higher key): '$r'"; cat "$A/co-check.out"; }
r=$(cocheck 02:00:00:00:00:01 now); [ -z "$r" ] && grep -q 'lower key and moves' "$A/co-check.out" && ok "ap-coord check: the unit with the lower key stays where it is" || { no "ap-coord check (lower key): '$r'"; cat "$A/co-check.out"; }
printf 'state=ENABLED\nfreq=5745\nsecondary_channel=1\nvht_oper_chwidth=1\nvht_oper_centr_freq_seg0_idx=155\n' > "$A/co-status"
r=$(cocheck 02:cc:00:00:00:99 now); [ -z "$r" ] && grep -q 'no other access point shares' "$A/co-check.out" && ok "ap-coord check: disjoint blocks (149-161 vs 36-48) = nothing happens" || { no "ap-coord check disjoint: '$r'"; cat "$A/co-check.out"; }
printf 'state=ENABLED\nfreq=5220\nsecondary_channel=-1\nvht_oper_chwidth=1\nvht_oper_centr_freq_seg0_idx=42\n' > "$A/co-status"
mkdir -p "$A/bin"; printf '#!/bin/sh\necho "Station aa:bb"\n' > "$A/bin/iw"; chmod +x "$A/bin/iw"
r=$(PATH=$A/bin:$PATH AP_COORD_QUIET=1-5 AP_COORD_NOW=14 cocheck 02:cc:00:00:00:99); [ -z "$r" ] && grep -q 'moving later' "$A/co-check.out" \
  && ok "ap-coord check: stations connected + outside the quiet hours = the move waits" || { no "ap-coord quiet hours: '$r'"; cat "$A/co-check.out"; }
r=$(PATH=$A/bin:$PATH AP_COORD_QUIET=1-5 AP_COORD_NOW=03 cocheck 02:cc:00:00:00:99); [ "$r" = "restart-band 5" ] && ok "ap-coord check: inside the quiet hours it restarts the radio" || no "ap-coord quiet window: '$r'"
# 2.4 GHz re-check (found on a house AP: a 20 MHz unit on 11 and its peer on 6 were reported as sharing 7-10 and the
# 2.4 GHz radio restarted every hour, dropping every client; the start-time plan itself treats 11 as free)
S24=$A/scan24; mk24() { # FREQ [SEC]: the peer's 2.4 GHz BSS on FREQ (20 MHz; SEC above|below = HT40)
  printf 'BSS 06:aa:bb:cc:22:22(on wl24-m)\n\tfreq: %s.0\n\tsignal: -50.00 dBm\n\tSSID: Plat 9\n' "$1" > "$S24"
  [ -z "${2:-}" ] || printf '\tHT operation:\n\t\t * primary channel: 1\n\t\t * secondary channel offset: %s\n\t\t * STA channel width: any\n' "$2" >> "$S24"; }
co24() { # OWN-FREQ [OWN-SECONDARY 0|1|-1] [now]: `check 24` against $S24; prints the restart log, output in co-check.out
  rm -f "$A/fake-ap.log"; [ -n "${KEEPST:-}" ] || rm -f "$A"/co3/patronus-ap-coord-restart-*; mkdir -p "$A/co3"; rm -f "$A/co3/ap5.conf"
  printf 'channel=0\ninterface=wl24-m\nbssid=02:cc:00:00:00:99\n' > "$A/co3/ap24.conf"
  printf 'state=ENABLED\nfreq=%s\nsecondary_channel=%s\n' "$1" "${2:-0}" > "$A/co-status24"
  AP_COORD_NOW=${AP_COORD_NOW:-03} AP_COORD_STATE=$A/co3 AP_BOARD=${CB24:-$A/co-board.sh} AP_RENDER_OUT=$A/co3 AP_COORD_AP=$fakeap AP_COORD_CHAN=${COCHAN:-/nonexistent} AP_COORD_SCAN_FILE=$S24 AP_COORD_STATUS_FILE=$A/co-status24 sh "$CO" check 24 "${3:-}" > "$A/co-check.out" 2>&1; cat "$A/fake-ap.log" 2>/dev/null; }
mk24 2437; r=$(co24 2462 0 now); [ -z "$r" ] && grep -q 'no other access point shares' "$A/co-check.out" \
  && ok "ap-coord check 24: 20 MHz on channel 11 vs a 20 MHz peer on channel 6 do not overlap (no restart)" || { no "ap-coord 24: ch11 vs ch6 restarted or flagged: '$r'"; cat "$A/co-check.out"; }
mk24 2462; r=$(co24 2437 0 now); [ -z "$r" ] && grep -q 'no other access point shares' "$A/co-check.out" \
  && ok "ap-coord check 24: the same holds the other way round (6 vs 11)" || { no "ap-coord 24: ch6 vs ch11: '$r'"; cat "$A/co-check.out"; }
mk24 2437; r=$(co24 2452 0 now); [ "$r" = "restart-band 24" ] && ok "ap-coord check 24: channel 9 vs a peer on 6 (3 apart) still overlaps -> restart" || { no "ap-coord 24: ch9 vs ch6: '$r'"; cat "$A/co-check.out"; }
mk24 2437; r=$(co24 2442 0 now); [ "$r" = "restart-band 24" ] && ok "ap-coord check 24: channel 7 vs a peer on 6 overlaps -> restart" || no "ap-coord 24: ch7 vs ch6: '$r'"
mk24 2437; r=$(co24 2437 0 now); [ "$r" = "restart-band 24" ] && ok "ap-coord check 24: the same channel overlaps -> restart" || no "ap-coord 24: ch6 vs ch6: '$r'"
mk24 2412 above; r=$(co24 2462 0 now); [ -z "$r" ] && ok "ap-coord check 24: a 40 MHz peer on 1+5 does not reach a 20 MHz unit on 11 (no restart)" || no "ap-coord 24: ch11 vs ht40 1+5: '$r'"
mk24 2412 above; r=$(co24 2437 0 now); [ "$r" = "restart-band 24" ] && ok "ap-coord check 24: a 40 MHz peer on 1+5 does reach a 20 MHz unit on 6" || no "ap-coord 24: ch6 vs ht40 1+5: '$r'"
mk24 2437; r=$(co24 2437 1 now); [ "$r" = "restart-band 24" ] && ok "ap-coord check 24: an HT40 unit counts its secondary channel (6+10 vs a peer on 6 overlaps)" || no "ap-coord 24: ht40: '$r'"
mk24 2462; r=$(co24 2437 1 now); [ "$r" = "restart-band 24" ] && ok "ap-coord check 24: an HT40 unit on 6+10 does overlap a peer on 11" || no "ap-coord 24: ht40 6+10 vs ch11: '$r'"
# quiet hours hold with or without stations; the first check (now) is exempt
mkdir -p "$A/bin-nost"; printf '#!/bin/sh\nexit 0\n' > "$A/bin-nost/iw"; chmod +x "$A/bin-nost/iw"
mk24 2437; r=$(PATH=$A/bin-nost:$PATH AP_COORD_QUIET=1-5 AP_COORD_NOW=14 co24 2442); [ -z "$r" ] && grep -q 'outside the quiet hours' "$A/co-check.out" \
  && ok "ap-coord check: outside the quiet hours a real overlap waits even with NO station connected" || { no "ap-coord quiet, no stations: '$r'"; cat "$A/co-check.out"; }
mk24 2437; r=$(PATH=$A/bin:$PATH AP_COORD_QUIET=1-5 AP_COORD_NOW=14 co24 2442); [ -z "$r" ] && ok "ap-coord check: outside the quiet hours a real overlap waits with stations connected" || no "ap-coord quiet, stations: '$r'"
mk24 2437; r=$(PATH=$A/bin-nost:$PATH AP_COORD_QUIET=1-5 AP_COORD_NOW=03 co24 2442); [ "$r" = "restart-band 24" ] && ok "ap-coord check: inside the quiet hours the overlap restarts the radio" || no "ap-coord quiet window 24: '$r'"
printf '. %s\nAP_COORD_QUIET=\n' "$A/co-board.sh" > "$A/co-board-anytime.sh"
mk24 2437; r=$(PATH=$A/bin-nost:$PATH CB24=$A/co-board-anytime.sh AP_COORD_NOW=14 co24 2442); [ "$r" = "restart-band 24" ] && ok "ap-coord check: empty AP_COORD_QUIET = any time" || no "ap-coord quiet empty: '$r'"
# loop guard: a restart that ended on the same channel is not repeated (same state dir, the next hourly check)
mk24 2437; r=$(AP_COORD_EPOCH=1000000 co24 2442 0 now); [ "$r" = "restart-band 24" ] || no "ap-coord loop guard setup: '$r'"
r=$(KEEPST=1 AP_COORD_EPOCH=1003600 co24 2442 0 now); [ -z "$r" ] && grep -q 'not moving again' "$A/co-check.out" \
  && ok "ap-coord check: after a restart that left the radio on the same channel, the next check does not restart again" || { no "ap-coord loop guard: '$r'"; cat "$A/co-check.out"; }
r=$(KEEPST=1 AP_COORD_EPOCH=1003600 co24 2442 0 now); [ -z "$r" ] || no "ap-coord loop guard repeat: '$r'"
r=$(KEEPST=1 AP_COORD_EPOCH=$((1000000 + 86400 + 60)) co24 2442 0 now); [ -z "$r" ] && ok "ap-coord check: the same-channel guard does not expire" || no "ap-coord loop guard repeated: '$r'"
# the FIRST check after a start (`now`) respects the quiet hours too (a restart at boot-time clock 14:00 would drop clients)
mk24 2437; r=$(PATH=$A/bin-nost:$PATH AP_COORD_QUIET=1-5 AP_COORD_NOW=14 co24 2442 0 now); [ -z "$r" ] && grep -q 'outside the quiet hours' "$A/co-check.out" \
  && ok "ap-coord check: the first check (now) outside the quiet hours does not restart either" || { no "ap-coord first check quiet: '$r'"; cat "$A/co-check.out"; }
# guard semantics: a failed move (ap-chan picks a channel, the radio stays) is not retried; bad state / backwards clock never block for good
mkdir -p "$A/bin-chan"; printf '%s\n' '#!/bin/sh' 'case "$1" in pick) echo 11;; move) echo "move $*" >> "$A/chan.log";; esac' > "$A/bin-chan/chan"; chmod +x "$A/bin-chan/chan"
export A; rm -f "$A/chan.log"
mk24 2437; r=$(COCHAN=$A/bin-chan/chan AP_COORD_EPOCH=4000000 co24 2442 0 now)
[ -s "$A/chan.log" ] && ok "ap-coord check: with ap-chan the overlap is answered by a move" || no "ap-coord move not attempted"
rm -f "$A/chan.log"; mk24 2437; r=$(KEEPST=1 COCHAN=$A/bin-chan/chan AP_COORD_EPOCH=4003600 co24 2442 0 now); [ ! -s "$A/chan.log" ] && [ -z "$r" ] && grep -q 'not moving again' "$A/co-check.out" \
  && ok "ap-coord check: a move that left the radio on the same channel is not retried within 24 h" || { no "ap-coord failed move retried: '$r'"; cat "$A/co-check.out"; }
rm -f "$A/chan.log"; mk24 2437; r=$(KEEPST=1 COCHAN=$A/bin-chan/chan AP_COORD_EPOCH=$((4000000 + 86400 + 1)) co24 2442 0 now); [ ! -s "$A/chan.log" ] \
  && ok "ap-coord check: failed moves are not repeatedly attempted" || no "ap-coord move guard repeated"
mk24 2437; printf 'garbage x\n' > "$A/co3/patronus-ap-coord-restart-24"; r=$(KEEPST=1 AP_COORD_EPOCH=5000000 co24 2442 0 now); [ "$r" = "restart-band 24" ] \
  && ok "ap-coord check: an unreadable guard file is ignored" || no "ap-coord garbage guard: '$r'"
mk24 2437; r=$(AP_COORD_EPOCH=6000000 co24 2442 0 now); r=$(KEEPST=1 AP_COORD_EPOCH=5000000 co24 2442 0 now); [ -z "$r" ] \
  && ok "ap-coord check: clock changes do not defeat the guard" || no "ap-coord backwards clock: '$r'"
if grep -n 'AP_COORD_LOOP_SECS' "$CO" docs/embedded-routers.md > /dev/null 2>&1; then no "ap-coord: untyped AP_COORD_LOOP_SECS knob is back"; else ok "ap-coord: no untyped loop-guard knob"; fi
mk24 2437; r=$(AP_COORD_EPOCH=2000000 co24 2442 0 now); r=$(KEEPST=1 AP_COORD_EPOCH=2003600 co24 2452 0 now); [ "$r" = "restart-band 24" ] && ok "ap-coord check: a restart that did move the radio (7 -> 9) does not block a later real overlap" || no "ap-coord loop guard, moved: '$r'"
mk24 2437; r=$(AP_COORD_EPOCH=3000000 co24 2442 0 now); mk24 2462; r=$(KEEPST=1 AP_COORD_EPOCH=3003600 co24 2412 0 now); [ ! -e "$A/co3/patronus-ap-coord-restart-24" ] && ok "ap-coord check: the guard is cleared once the overlap is gone" || no "ap-coord loop guard not cleared"
AP_COORD_SCAN_FILE=$FX co plan 5 phy0 > /dev/null 2>&1; [ -s "$A/co/peers-5" ] && ok "ap-coord plan: records the peers it heard (ap-steer knows another access point exists)" || no "ap-coord plan wrote no peers-5"
AP_COORD_SCAN_FILE=/dev/null co plan 5 phy0 > /dev/null 2>&1; [ ! -e "$A/co/peers-5" ] && ok "ap-coord plan: no peer heard = no peers file" || no "ap-coord plan left a stale peers-5"
# the kernel can cut a scan short (iw: exit 0, no message, the cached list): the pre-start scan repeats until two in a row agree
# (hwsim: the first scan of a band ended after 0.1 s, a peer on channel 11 was missed, a leftover of another network made the list
# look real)
mkdir -p "$A/bin-ab"; printf '%s\n' '#!/bin/sh' 'case "$*" in *" scan "*|*" scan") n=$(cat "$AB_N" 2>/dev/null || echo 0); n=$((n + 1)); echo $n > "$AB_N"' \
  '  if [ -n "${AB_ALT:-}" ]; then printf "BSS 06:de:ad:00:00:%02d(on wl24-coord)\n\tfreq: 2412.0\n\tsignal: -30.00 dBm\n\tSSID: leftover\n" $n' \
  '  elif [ $n -le ${AB_CUT:-1} ]; then printf "BSS 06:de:ad:00:00:01(on wl24-coord)\n\tfreq: 2412.0\n\tsignal: -30.00 dBm\n\tSSID: leftover\n"; else printf "BSS 06:de:ad:00:00:01(on wl24-coord)\n\tfreq: 2412.0\n\tsignal: -30.00 dBm\n\tSSID: leftover\nBSS 06:aa:bb:cc:22:22(on wl24-coord)\n\tfreq: 2462.0\n\tsignal: -40.00 dBm\n\tSSID: Plat 9\n"; fi;; esac' 'exit 0' > "$A/bin-ab/iw"
printf '#!/bin/sh\nexit 0\n' > "$A/bin-ab/ip"; chmod +x "$A/bin-ab/iw" "$A/bin-ab/ip"
rm -f "$A/co/coord-24" "$A/ab-n"; PATH=$A/bin-ab:$PATH AB_N=$A/ab-n AP_CHAN_SMART24=0 co plan 24 phy1 > "$A/co-abort.out" 2>&1
[ "$(cat "$A/co/coord-24" 2>/dev/null)" = "7 8 9 10 11 12 13 14" ] && [ "$(cat "$A/ab-n")" = 3 ] \
  && ok "ap-coord plan: a scan the kernel cut short (only a leftover heard) is repeated until two agree; the peer on channel 11 is found" || { no "ap-coord cut-short scan: '$(cat "$A/co/coord-24" 2>&1)' scans=$(cat "$A/ab-n" 2>&1)"; cat "$A/co-abort.out"; }
rm -f "$A/co/coord-24" "$A/ab-n"; PATH=$A/bin-ab:$PATH AB_N=$A/ab-n AB_ALT=1 AP_COORD_SCAN_TRIES=3 AP_CHAN_SMART24=0 co plan 24 phy1 > "$A/co-abort.out" 2>&1
[ "$(cat "$A/ab-n")" = 3 ] && grep -q 'kept hearing different' "$A/co-abort.out" \
  && ok "ap-coord plan: scans that never agree stop after AP_COORD_SCAN_TRIES and say so" || { no "ap-coord scan limit: scans=$(cat "$A/ab-n" 2>&1)"; cat "$A/co-abort.out"; }
rm -f "$A/co/coord-24" "$A/ab-n"; PATH=$A/bin-ab:$PATH AB_N=$A/ab-n AB_CUT=0 AP_CHAN_SMART24=0 co plan 24 phy1 > "$A/co-abort.out" 2>&1
[ "$(cat "$A/ab-n")" = 2 ] && ok "ap-coord plan: a first scan that already hears everything costs one extra scan, not more" || no "ap-coord stable scan count: $(cat "$A/ab-n" 2>&1)"

# 3a2. channel choice by measurement (docs 12.19): ap-chan scoring, the start-time pick through ap-coord plan (serialized
#      between units), the nightly re-check with hysteresis + agreeing samples, the move by CSA, and the history
CH=$O/usr/libexec/patronus/ap-chan; C2=$A/ch; mkdir -p "$C2/run" "$C2/db"
chx() { AP_BOARD=${CHB:-$A/co-board.sh} AP_RENDER_OUT=$C2/run AP_CHAN_DB=$C2/db AP_SYSFS=$A/sys AP_CHAN_AP=$O/usr/libexec/patronus/ap \
  AP_CHAN_COORD=$CO AP_COORD_CHAN=$CH AP_CHAN_NOW=${NOW:-1000000} AP_CHAN_NOSLEEP=1 AP_COORD_NOSLEEP=1 sh "$@"; }
# score: 5 GHz, 80 MHz. Block 36-48 busy 40-50 % with a strong neighbour, block 149-161 5 % with one neighbour -> 149 first
printf 'S 36 400 200\nS 40 400 160\nS 44 400 160\nS 48 400 160\nS 149 400 20\nS 153 400 20\nS 157 400 20\nS 161 400 20\nB 3c:de:ad:be:ef:01 5180 -60 above 80 42 Neighbour\nB 3c:de:ad:be:ef:02 5745 -70 above 80 155 Other\n' > "$C2/m5"
sc=$(chx "$CH" score 5 "36 40 44 48 149 153 157 161" < "$C2/m5")
[ "$(echo "$sc" | head -1)" = "149 7.0 5.0 1" ] && [ "$(echo "$sc" | grep '^36 ')" = "36 46.0 44.0 1" ] \
  && ok "ap-chan score: busy % from comparable samples (primary counted twice) + 2 per access point heard; the quiet block wins" \
  || { no "ap-chan score 5 GHz"; echo "$sc" | sed 's/^/    /'; }
sc=$(chx "$CH" score 5 "36 40 44 48 149 153 157 161" 153 < "$C2/m5")
[ "$(echo "$sc" | head -1 | cut -d' ' -f1)" = 153 ] && ok "ap-chan score: on equal scores the channel in use comes first (nothing to gain by moving)" \
  || { no "ap-chan score tie"; echo "$sc" | head -3 | sed 's/^/    /'; }
# 2.4 GHz: equal busy everywhere; a strong neighbour on 3 overlaps 1 (2 away) and 6 (3 away); a co-channel one on 11 costs 2
printf 'S 1 400 120\nS 6 400 120\nS 11 400 120\nB 3c:00:00:00:00:03 2422 -62 none 20 0 Near\nB 3c:00:00:00:00:0b 2462 -70 none 20 0 Co\nB 3c:00:00:00:00:0c 2462 -95 none 20 0 TooFar\n' > "$C2/m24"
sc=$(chx "$CH" score 24 "1 6 11" < "$C2/m24" | tr '\n' '|')
[ "$sc" = "11 32.0 30.0 1|6 34.0 30.0 0|1 36.0 30.0 0|" ] \
  && ok "ap-chan score 2.4 GHz: partly overlapping strong neighbours cost by overlap, co-channel ones by count, weaker than -90 dBm ignored" \
  || no "ap-chan score 2.4 GHz: $sc"
# the history line is valid JSON with every field
chx "$CH" note 5 start "unit test" > /dev/null; python3 -c "import json,sys; [json.loads(l) for l in open(sys.argv[1])]" "$C2/db/history" \
  && ok "ap-chan history: one JSON object per line" || { no "ap-chan history JSON"; cat "$C2/db/history"; }
# start: ap-coord plan scans, ap-chan measures (canned scan + survey) and pins its best candidate for the renderer
printf 'Survey data from wl5-coord\n\tfrequency:\t\t\t5180 MHz\n\tchannel active time:\t\t105 ms\n\tchannel busy time:\t\t80 ms\n' > "$C2/survey"
for c in 40 44 48 149 153 157 161 165; do printf 'Survey data from wl5-coord\n\tfrequency:\t\t\t%s MHz\n\tchannel active time:\t\t105 ms\n\tchannel busy time:\t\t%s ms\n' $((5000 + c * 5)) $([ $c -ge 149 ] && echo 10 || echo 60) >> "$C2/survey"; done
sed 's/busy time:\t\t60 ms/busy time:\t\t1 ms/' "$C2/survey" > "$C2/survey2b"
rm -f "$C2/db/history"
AP_COORD_SCAN_FILE=$FX AP_CHAN_SCAN_FILE=$FX AP_CHAN_SURVEY_FILE=$C2/survey chx "$CO" plan 5 phy0 > "$C2/plan.out" 2>&1
# the peer (Plat 9) sits on 36-48: not a candidate; NeighbourNet on 149-161 (-60) and a hidden BSS on 161 cost points
[ "$(cat "$C2/run/coord-5" 2>/dev/null)" = "36 40 44 48" ] && [ "$(cat "$C2/run/chan-5" 2>/dev/null)" = 149 ] \
  && grep -q '"event":"start"' "$C2/db/history" && grep -q '"chosen":149' "$C2/run/chan-status-5" \
  && ok "ap-coord plan + ap-chan pick: the peer's block is out, the measured best channel (149) is pinned, history + status written" \
  || { no "ap-chan start pick: chan-5=$(cat "$C2/run/chan-5" 2>&1)"; cat "$C2/plan.out" "$C2/run/chan-score-5" 2>/dev/null | sed 's/^/    /'; }
# a unit of this network that ap-coord's own scan missed but ap-chan's measurement hears: its block is added to
# ap-coord's list and never picked (found on hardware: the other unit's 2.4 GHz channel was chosen)
: > "$C2/scan-none"; rm -f "$C2/run/coord-5" "$C2/run/chan-5"
AP_COORD_SCAN_FILE=$C2/scan-none AP_CHAN_SCAN_FILE=$FX AP_CHAN_SURVEY_FILE=$C2/survey2b chx "$CO" plan 5 phy0 > "$C2/planm.out" 2>&1
[ "$(cat "$C2/run/coord-5" 2>/dev/null)" = "36 40 44 48" ] && [ "$(cat "$C2/run/chan-5" 2>/dev/null)" = 149 ] && grep -q 'heard on channels 36 40 44 48' "$C2/planm.out" \
  && ok "ap-chan: a unit of this network heard only by the measurement is avoided (its block joins ap-coord's list)" \
  || { no "ap-chan peer merge: coord-5='$(cat "$C2/run/coord-5" 2>&1)' chan-5='$(cat "$C2/run/chan-5" 2>&1)'"; cat "$C2/planm.out" | sed 's/^/    /'; }
python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert d['candidates'] and d['reason'].startswith('channel 149')" "$C2/run/chan-status-5" \
  && ok "ap-chan status: JSON with the reason and every candidate (Wi-Fi page 'why this channel')" || { no "ap-chan status JSON"; cat "$C2/run/chan-status-5"; }
grep -q '^peers-5\|aa:bb:cc:11:11' "$C2/db/peers-5" && ok "ap-chan remember: the unit heard is recorded for the next start's order" || { no "ap-chan remember"; cat "$C2/db/peers-5" 2>&1; }
printf '. %s\n%s\n' "$A/co-board.sh" "$TWO" > "$A/board-chp.sh"; mkdir -p "$A/chp"; cp "$C2/run/chan-5" "$C2/run/coord-5" "$A/chp/"
AP_BOARD=$A/board-chp.sh AP_RENDER_OUT=$A/chp AP_SYSFS=$A/sys AP_PHY5=phy0 AP_PHY24=phy1 sh "$O/usr/libexec/patronus/ap" render > "$A/chp.out" 2>&1
[ "$(seg chp chanlist)" = "149 153 157 161" ] && [ "$(seg chp channel)" = 0 ] && ok "ap: ACS may use only the measured channel's 80 MHz block (channel=0, chanlist=149 153 157 161: hostapd refuses a lone primary at 80 MHz)" || no "ap render with chan-5: $(seg chp chanlist)"
echo 157 > "$A/chp/chan-5"; AP_BOARD=$A/board-chp.sh AP_RENDER_OUT=$A/chp AP_SYSFS=$A/sys AP_PHY5=phy0 AP_PHY24=phy1 sh "$O/usr/libexec/patronus/ap" render > "$A/chp.out" 2>&1
[ "$(seg chp chanlist)" = "157 149 153 161" ] && ok "ap: the measured primary comes first, then the rest of its block" || no "ap render with chan-5=157: $(seg chp chanlist)"
printf '. %s\nAP_HT5=20\n' "$A/board-chp.sh" > "$A/board-chp20.sh"; AP_BOARD=$A/board-chp20.sh AP_RENDER_OUT=$A/chp AP_SYSFS=$A/sys AP_PHY5=phy0 AP_PHY24=phy1 sh "$O/usr/libexec/patronus/ap" render > "$A/chp.out" 2>&1
[ "$(seg chp chanlist)" = 157 ] && ok "ap: at 20 MHz the measured channel alone" || no "ap render 20 MHz pin: $(seg chp chanlist)"
echo 36 > "$A/chp/chan-5"; AP_BOARD=$A/board-chp.sh AP_RENDER_OUT=$A/chp AP_SYSFS=$A/sys AP_PHY5=phy0 AP_PHY24=phy1 sh "$O/usr/libexec/patronus/ap" render > "$A/chp.out" 2>&1
[ "$(seg chp chanlist)" = "149 153 157 161" ] && grep -q 'no longer allowed' "$A/chp.out" && ok "ap: a measured channel that is no longer a candidate (peer moved there) is ignored" || no "ap: stale chan-5: $(seg chp chanlist)"
printf '. %s\nAP_CHAN_SMART5=0\n' "$A/board-chp.sh" > "$A/board-chp0.sh"; echo 149 > "$A/chp/chan-5"
AP_BOARD=$A/board-chp0.sh AP_RENDER_OUT=$A/chp AP_SYSFS=$A/sys AP_PHY5=phy0 AP_PHY24=phy1 sh "$O/usr/libexec/patronus/ap" render > "$A/chp.out" 2>&1
[ "$(seg chp chanlist)" = "149 153 157 161" ] && ok "ap: AP_CHAN_SMART5=0 = plain ACS over every candidate" || no "ap: AP_CHAN_SMART5=0: $(seg chp chanlist)"
# simultaneous start: a known unit with a LOWER key (picks first) that is not on air -> wait (AP_CHAN_WAIT), then pick anyway;
# one with a higher key, or one forgotten (not heard for AP_CHAN_FORGET), is not waited for
echo "00:00:00:00:01 999000" > "$C2/db/peers-5"; rm -f "$C2/db/history"
CHB=$A/board-chw.sh; printf '. %s\nAP_CHAN_WAIT=10 AP_CHAN_JITTER=0\n' "$A/co-board.sh" > "$CHB"
e=$(chx "$CH" earlier 5 phy0); [ "$e" = "10 00:00:00:00:01" ] && ok "ap-chan earlier: a known unit with a lower key picks first (wait limit + key)" || no "ap-chan earlier: '$e'"
AP_COORD_SCAN_FILE=$FX AP_CHAN_SCAN_FILE=$FX AP_CHAN_SURVEY_FILE=$C2/survey chx "$CO" plan 5 phy0 > "$C2/plan2.out" 2>&1
grep -q 'not on air after 10 s: 00:00:00:00:01' "$C2/db/history" && [ "$(cat "$C2/run/chan-5")" = 149 ] \
  && ok "ap-coord plan: waits for the earlier unit, then picks anyway after AP_CHAN_WAIT (no single point of failure)" || { no "ap-coord plan wait"; cat "$C2/plan2.out" "$C2/db/history" | sed 's/^/    /'; }
echo "aa:bb:cc:11:11 999000" > "$C2/db/peers-5"; e=$(chx "$CH" earlier 5 phy0); [ -z "$e" ] && ok "ap-chan earlier: a unit with a higher key waits for this one, not the other way round" || no "ap-chan earlier higher: '$e'"
echo "00:00:00:00:01 1" > "$C2/db/peers-5"; e=$(chx "$CH" earlier 5 phy0); [ -z "$e" ] && ok "ap-chan earlier: a unit not heard for AP_CHAN_FORGET is not waited for" || no "ap-chan earlier forgotten: '$e'"
# an earlier unit that IS on air (in the scan): no wait at all, its block is avoided
echo "00:00:00:00:01 999000" > "$C2/db/peers-5"; sed 's/^BSS 06:aa:bb:cc:11:11/BSS 06:00:00:00:00:01/' "$FX" > "$C2/scan-early"; rm -f "$C2/db/history"
AP_COORD_SCAN_FILE=$C2/scan-early AP_CHAN_SCAN_FILE=$C2/scan-early AP_CHAN_SURVEY_FILE=$C2/survey chx "$CO" plan 5 phy0 > "$C2/plan3.out" 2>&1
grep -q 'waited 0 s until' "$C2/db/history" && ok "ap-coord plan: the earlier unit is already on air -> no wait" || { no "ap-coord plan earlier on air"; cat "$C2/plan3.out" "$C2/db/history" | sed 's/^/    /'; }
CHB=
# nightly re-check: the radio runs on 36/80 (status file); samples see 149 clearly better 3 times -> CSA to 149
mkdir -p "$C2/run2"; printf 'channel=0\ninterface=wl5-m\nbssid=94:00:5e:10:20:d7\nbss=wl5-g\nbssid=96:00:5e:10:20:d7\n' > "$C2/run2/ap5.conf"
printf 'state=ENABLED\nfreq=5180\nchannel=36\n' > "$C2/st"
cat > "$C2/cli" <<EOF
#!/bin/sh
echo "\$*" >> $C2/cli.log
case "\$5" in chan_switch) f=\$7; printf 'state=ENABLED\\nfreq=%s\\nchannel=%s\\n' \$f \$(( (f - 5000) / 5 )) > $C2/st; echo OK;; esac
EOF
chmod +x "$C2/cli"
printf 'Survey data from wl5-m\n\tfrequency:\t\t\t5180 MHz [in use]\n\tchannel active time:\t\t100000 ms\n\tchannel busy time:\t\t40000 ms\n' > "$C2/survey2"
for c in 40 44 48 149 153 157 161; do printf 'Survey data from wl5-m\n\tfrequency:\t\t\t%s MHz\n\tchannel active time:\t\t105 ms\n\tchannel busy time:\t\t%s ms\n' $((5000 + c * 5)) $([ $c -ge 149 ] && echo 5 || echo 50) >> "$C2/survey2"; done
printf '10000 3000\n40000 30000\n' > "$C2/home"   # this channel over the window: 30000 ms active, 27000 busy, own airtime 3000
rc() { : > "$C2/cli.log"; AP_RENDER_OUT=$C2/run2 AP_CLI=$C2/cli AP_CHAN_STATUS_FILE=$C2/st AP_CHAN_SCAN_FILE=$C2/scan-none \
  AP_CHAN_HOME_FILE=$C2/home AP_COORD_SCAN_FILE=$C2/scan-none AP_CHAN_SURVEY_FILE=${SV:-$C2/survey2} AP_CHAN_OWN_MS=${OWN:-3000} AP_CHAN_CSA_OK=${CSA:-1} AP_BOARD=$A/co-board.sh AP_CHAN_DB=$C2/db AP_SYSFS=$A/sys \
  AP_CHAN_AP=${CHAP:-$O/usr/libexec/patronus/ap} AP_CHAN_COORD=$CO AP_CHAN_NOW=2000000 AP_CHAN_NOSLEEP=1 sh "$CH" recheck 5 > "$C2/rc.out" 2>&1; }
: > "$C2/scan-none"; rm -f "$C2/db/history"; rc
grep -q 'chan_switch 10 5745 sec_channel_offset=1 center_freq1=5775 bandwidth=80 ht vht he' "$C2/cli.log" && grep -q 'channel=149' "$C2/st" \
  && [ "$(grep -c "\"event\":\"sample\"" "$C2/db/history")" = 3 ] && grep -q '"event":"move".*by CSA' "$C2/db/history" \
  && ok "ap-chan recheck: 80 % busy (own airtime left out) vs 5 %: better in 3 samples in a row -> channel switch announcement to 149/80" \
  || { no "ap-chan recheck move"; cat "$C2/rc.out" "$C2/cli.log" "$C2/db/history" | sed 's/^/    /'; }
# the status names the block and the primary that really runs, after a channel switch too (docs 12.19)
python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert d['current']==149 and d['block']==[149,153,157,161] and d['chosen']==149, d" "$C2/run2/chan-status-5" \
  && ok "ap-chan move (CSA): the status records the running primary and its 80 MHz block" || { no "ap-chan status after CSA"; cat "$C2/run2/chan-status-5"; }
# hostapd's ACS picks its own primary inside the pinned block: measured 48, running 36 (hardware, 2026-11-18)
mkdir -p "$C2/run3"; rm -f "$C2/db/history"
printf '{"band":"5","mode":"start","time":1,"chosen":48,"current":null,"block":[36,40,44,48],"width":80,"csa":true,"reason":"channel 48: 5%% busy","candidates":[{"channel":48,"score":5.0,"busy":5.0,"neighbours":0}]}\n' > "$C2/run3/chan-status-5"
printf 'state=ENABLED\nfreq=5180\nchannel=36\n' > "$C2/st3"
sy() { AP_RENDER_OUT=$C2/run3 AP_CHAN_STATUS_FILE=$C2/st3 AP_BOARD=$A/co-board.sh AP_CHAN_DB=$C2/db AP_CHAN_NOW=2000000 AP_CHAN_NOSLEEP=1 AP_CHAN_SYNC_WAIT=${W:-90} sh "$CH" sync 5 > "$C2/sy.out" 2>&1; }
sy
python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert d['chosen']==48 and d['current']==36 and d['block']==[36,40,44,48] and d['reason']=='channel 48: 5% busy' and len(d['candidates'])==1, d" "$C2/run3/chan-status-5" \
  && grep -q '"event":"primary".*"channel":36.*primary 36 inside the pinned block 36 40 44 48' "$C2/db/history" \
  && ok "ap-chan sync: measured 48, hostapd runs 36 in the same 80 MHz block -> status keeps chosen 48 and records current 36 + block, history says why" \
  || { no "ap-chan sync inside the block"; cat "$C2/run3/chan-status-5" "$C2/db/history" "$C2/sy.out"; }
# a radio that is not serving is never recorded (waits AP_CHAN_SYNC_WAIT, then leaves the status alone)
printf 'state=DISABLED\nchannel=36\n' > "$C2/st3"; printf '{"band":"5","chosen":48,"current":null,"block":[36,40,44,48],"candidates":[]}\n' > "$C2/run3/chan-status-5"; W=6 sy
grep -q '"current":null' "$C2/run3/chan-status-5" && grep -q 'not serving' "$C2/sy.out" \
  && ok "ap-chan sync: a radio that is not serving leaves the status alone and says so" || { no "ap-chan sync on a disabled radio"; cat "$C2/run3/chan-status-5" "$C2/sy.out"; }
# the renderer's start path launches the sync for each band it started
grep -q 'ap-chan}' "$O/usr/libexec/patronus/ap" && grep -q 'sync \$b' "$O/usr/libexec/patronus/ap" \
  && ok "ap start: runs ap-chan sync per started band (the running primary reaches the Wi-Fi page)" || no "ap start does not sync the channel status"
# small gain: stays (hysteresis), nothing switched
sed 's/busy time:\t\t50 ms/busy time:\t\t5 ms/' "$C2/survey2" > "$C2/survey3"
printf 'state=ENABLED\nfreq=5180\nchannel=36\n' > "$C2/st"; printf '10000 3000\n40000 6000\n' > "$C2/home"; rm -f "$C2/db/history"; SV=$C2/survey3 OWN=0 rc
[ ! -s "$C2/cli.log" ] || ! grep -q chan_switch "$C2/cli.log" && grep -q '"event":"stay"' "$C2/db/history" \
  && ok "ap-chan recheck: a channel only slightly better (score 6.9 vs 4.8: under AP_CHAN_MIN_GAIN) -> stays, logged with the reason" \
  || { no "ap-chan recheck hysteresis"; cat "$C2/rc.out" "$C2/cli.log" | sed 's/^/    /'; }
# no CSA support -> the radio is restarted onto the pinned channel instead
printf 'state=ENABLED\nfreq=5180\nchannel=36\n' > "$C2/st"; printf '10000 3000\n40000 30000\n' > "$C2/home"; rm -f "$C2/db/history" "$A/fake-ap.log"
cat > "$C2/apwrap" <<EOF
#!/bin/sh
case "\$1" in candidates) exec sh $O/usr/libexec/patronus/ap "\$@";; *) echo "\$@" >> $A/fake-ap.log;; esac
EOF
chmod +x "$C2/apwrap"; rm -f "$A/fake-ap.log" "$C2/db/history"; CSA=0 CHAP=$C2/apwrap rc
grep -q 'restart-band 5' "$A/fake-ap.log" && [ "$(cat "$C2/run2/chan-5")" = 149 ] && grep -q '"event":"move".*by restart' "$C2/db/history" \
  && ok "ap-chan move: a driver without channel switch support -> radio restart pinned to the chosen channel" || { no "ap-chan move without CSA"; cat "$C2/rc.out" "$A/fake-ap.log" 2>&1 | sed 's/^/    /'; }
# a fixed channel is never re-checked
printf 'channel=44\ninterface=wl5-m\n' > "$C2/run2/ap5.conf"; rc; grep -q 'fixed channel' "$C2/rc.out" && ok "ap-chan recheck: a fixed channel is left alone" || no "ap-chan recheck fixed"
# due: once a day at AP_CHAN_TIME, later by AP_CHAN_STAGGER per unit that comes first
dueat() { rm -f "$C2/run2/chan-done-5"; AP_RENDER_OUT=$C2/run2 AP_BOARD=$A/co-board.sh AP_CHAN_DB=$C2/db AP_SYSFS=$A/sys AP_CHAN_HM=$1 AP_CHAN_NOW=2000000 sh "$CH" due 5 && echo due; }
printf 'channel=0\ninterface=wl5-m\nbssid=94:00:5e:10:20:d7\n' > "$C2/run2/ap5.conf"; rm -f "$C2/db/peers-5"
# boot guard hostapd check: every BSS the renderer wrote must be served (a radio whose hostapd gave up leaves no socket;
# found on hardware: 5 GHz down, 2.4 GHz up, the trial was confirmed)
GH=$W/gh; mkdir -p "$GH/ctl" "$GH/run" "$GH/bin" "$GH/sys/phy0" "$GH/gr"; printf 'AP_SSIDS=m\n' > "$GH/ap.env"
printf 'interface=wl5-m\nbss=wl5-g\n' > "$GH/run/ap5.conf"; printf 'interface=wl24-m\n' > "$GH/run/ap24.conf"
printf '#!/bin/sh\ncase "$1" in -v) echo "hostapd v2.11";; *) sleep 30;; esac\n' > "$GH/bin/hostapd"
printf '#!/bin/sh\necho state=ENABLED\n' > "$GH/bin/hostapd_cli"; chmod +x "$GH/bin/hostapd" "$GH/bin/hostapd_cli"
"$GH/bin/hostapd" run & ghp=$!
for i in wl24-m wl5-g; do python3 -c 'import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$GH/ctl/$i"; done
ghc() { env GUARD_PATH="$GH/bin" GUARD_CONF_DIR="$GH" GUARD_RUN="$GH/gr" GUARD_RELEASE="$GH/gr/release" PATRONUS_DATA="$GH" GUARD_CHECKS=hostapd \
  GUARD_HOSTAPD_CTRL="$GH/ctl" GUARD_AP_RUN="$GH/run" GUARD_AP_ENV="$GH/ap.env" GUARD_SYSWIFI="$GH/sys" sh "$O/usr/sbin/patronus-guard" check 2>&1; }
o=$(ghc); case "$o" in *"hostapd FAIL wl5-m: not served (ap5.conf)"*) ok "patronus-guard: a configured BSS without hostapd fails the boot check (one radio down)";; *) no "patronus-guard hostapd check with wl5-m missing: $o";; esac
python3 -c 'import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$GH/ctl/wl5-m"
o=$(ghc); case "$o" in "hostapd ok") ok "patronus-guard: every BSS served = hostapd ok";; *) no "patronus-guard hostapd check all served: $o";; esac
kill $ghp 2>/dev/null; wait $ghp 2>/dev/null
[ "$(dueat 0335)/$(dueat 1200)/$(dueat 0329)" = "due//" ] && ok "ap-chan due: in the hour after 03:30, not at noon or before" || no "ap-chan due: $(dueat 0335)/$(dueat 1200)/$(dueat 0329)"
r=$(rm -f "$C2/run2/chan-done-5"; for i in 1 2; do AP_RENDER_OUT=$C2/run2 AP_BOARD=$A/co-board.sh AP_CHAN_DB=$C2/db AP_CHAN_HM=0340 AP_CHAN_NOW=2000000 sh "$CH" due 5 && echo due; done)
[ "$r" = "due" ] && ok "ap-chan due: once per day" || no "ap-chan due twice: $r"
echo "00:00:00:00:01 1999000" > "$C2/db/peers-5"
[ "$(dueat 0335)/$(dueat 0405)" = "/due" ] && ok "ap-chan due: a unit with one unit ahead of it re-checks AP_CHAN_STAGGER (30 min) later: never both at once" || no "ap-chan due stagger: $(dueat 0335)/$(dueat 0405)"
rm -f "$C2/db/peers-5"

# 3b. limits for misbehaving stations (patronus-xbss.diff) are radio settings in the render, defaults from board.sh
aprender lim "$TWO"
[ "$(seg lim patronus_xbss_max)/$(seg lim patronus_xbss_hold)/$(seg lim patronus_authfail_max)/$(seg lim patronus_authfail_hold_max)" = "6/30/10/3600" ] \
  && [ "$(s24 lim patronus_authfail_window)" = 60 ] && ok "ap: hostapd station limits rendered per radio with the board.sh defaults" || no "ap: station limits: $(grep patronus_ "$A/lim/ap5.conf" | tr '\n' ' ')"
aprender lim2 "$TWO
AP_AUTHFAIL_MAX=0 AP_XBSS_HOLD=x AP_AUTHFAIL_HOLD_MAX=999999"
[ "$(seg lim2 patronus_authfail_max)/$(seg lim2 patronus_xbss_hold)/$(seg lim2 patronus_authfail_hold_max)" = "0/30/86400" ] && grep -q 'AP_XBSS_HOLD=x is not a whole number' "$A/lim2.out" \
  && ok "ap: station limits: 0 = off, a bad value falls back to the default, the top is clamped (with messages)" || no "ap: station limits validation: $(grep patronus_ "$A/lim2/ap5.conf" | tr '\n' ' ')"

# 3c. ap-steer (docs 12.18): in the day it only ASKS (802.11v BSS transition request, after an 802.11k beacon report
# when the station does them); a disconnect only in the quiet hours, only for an idle station that ignored the request
# (or cannot take one), at most once per AP_STEER_KICK_EVERY; busy, strong, exempt and "no better AP" stations stay
ST=$A/st; rm -rf "$ST"; mkdir -p "$ST/dump" "$ST/run" "$ST/sta"
printf 'interface=wl5-m\nbssid=94:00:00:00:00:01\nssid=Home Net\nbss=wl5-g\nbssid=96:00:00:00:00:01\nssid=Guest\n' > "$ST/run/ap5.conf"
printf 'interface=wl24-m\nbssid=94:00:00:00:00:02\nssid=Home Net\n' > "$ST/run/ap24.conf"
echo "aa:00:00:00:00:0f" > "$ST/run/deny-wl5-g"; : > "$ST/run/deny-wl5-m"; : > "$ST/run/deny-wl24-m"
echo "06:aa:bb:cc:11:11 5180 -60 none 80 42 Home_Net" > "$ST/run/peers-5"
echo "06:aa:bb:cc:11:12 2437 -60 none 20 0 Home_Net" > "$ST/run/peers-24"
# fake hostapd_cli: `sta MAC` answers from $ST/sta/MAC, everything else is logged as "NOW IF CMD ARGS"
printf '#!/bin/sh\nif=$4; c=$5; shift 5\ncase "$c" in sta) cat %s/sta/"$1" 2>/dev/null;; status) [ "$if" = wl5-m ] && echo channel=36;; *) echo "$AP_STEER_NOW $if $c $*" >> %s/cli.log;; esac\n' "$ST" "$ST" > "$ST/cli"; chmod +x "$ST/cli"
BTM='ext_capab=0400080000000040'; BCN='rrm_enabled_capab=7000000000'
stsay() { # IF MAC SIGNAL BYTES CONNECTED (appends a station to the fake dump of IF)
  printf 'Station %s (on %s)\n\tinactive time:\t100 ms\n\trx bytes:\t%s\n\ttx bytes:\t0\n\tsignal:  \t%s [%s, %s] dBm\n\tsignal avg:\t%s [%s, %s] dBm\n\tconnected time:\t%s seconds\n' \
    "$2" "$1" "$4" "$3" "$3" "$3" "$3" "$3" "$3" "$5" >> "$ST/dump/$1"
  [ -z "${6:-}" ] || printf '\trx packets:\t%s\n\ttx packets:\t%s\n' "$6" "${7:-0}" >> "$ST/dump/$1"; }
fdbhead() { printf 'port no\tmac addr\t\tis local?\tageing timer\n' > "$ST/fdb"; }
stround() { # NOW CLOCK BOARD-EXTRA: one round
  printf '. %s\n%s\n' "$O/etc/patronus/board.sh" "$3" > "$ST/board.sh"
  AP_BOARD=$ST/board.sh AP_RENDER_OUT=$ST/run AP_STEER_STATE=$ST/state AP_STEER_DB=$ST/db AP_STEER_NOW=$1 AP_STEER_CLOCK=$2 \
    AP_STEER_DUMP_DIR=$ST/dump AP_STEER_FDB_FILE=$ST/fdb AP_STEER_WIRED="1 2 3 4 5" AP_CLI=$ST/cli \
    sh "$O/usr/libexec/patronus/ap-steer" once >> "$ST/out" 2>&1; rm -f "$ST/dump"/*; }
SB="AP_STEER=1 AP_STEER_AFTER=60"
fdbhead; : > "$ST/cli.log"
echo "$BTM" > "$ST/sta/aa:00:00:00:00:02"; echo "$BTM" > "$ST/sta/aa:00:00:00:00:03"; printf '%s\n%s\n' "$BTM" "$BCN" > "$ST/sta/aa:00:00:00:00:04"
echo "$BTM" > "$ST/sta/aa:00:00:00:00:05"
for n in 1000 1100 1200; do b=$((n * 10))
  stsay wl5-m aa:00:00:00:00:01 -80 "$b" 700           # weak, idle, no 802.11v (legacy)
  stsay wl5-m aa:00:00:00:00:02 -80 "$b" 700           # weak, idle, 802.11v
  stsay wl5-m aa:00:00:00:00:03 -80 $((n * 9000000)) 700   # weak but busy (~72 Mbit/s), 802.11v
  stsay wl5-m aa:00:00:00:00:04 -80 "$b" 700           # weak, idle, 802.11v + 802.11k
  stsay wl5-m aa:00:00:00:00:05 -80 "$b" 700           # weak, idle, exempt
  stsay wl24-m aa:00:00:00:00:06 -50 "$b" 700          # strong
  stround $n 14:00 "$SB AP_STEER_EXEMPT=aa:00:00:00:00:05"; done
grep -q ' deny_acl ' "$ST/cli.log" && no "ap-steer: disconnected a station outside the quiet hours: $(grep deny_acl "$ST/cli.log")" \
  || ok "ap-steer: outside the quiet hours no station is ever disconnected (legacy, 802.11v, 802.11k, busy, exempt, strong)"
[ "$(grep -c 'bss_tm_req aa:00:00:00:00:02 pref=1 abridged=1 valid_int=255 neighbor=06:aa:bb:cc:11:11,0x0000008f,115,36,9,0301ff$' "$ST/cli.log")" = 1 ] \
  && ok "ap-steer: a weak idle 802.11v station is asked once (per AP_STEER_BTM_EVERY) to move to the other unit's BSS of its SSID and band" \
  || { no "ap-steer: no/odd move request for 02"; cat "$ST/cli.log"; }
grep -q 'aa:00:00:00:00:0[1356]' "$ST/cli.log" && no "ap-steer: asked a legacy, busy, exempt or strong station: $(grep 'aa:00:00:00:00:0[1356]' "$ST/cli.log")" \
  || ok "ap-steer: legacy (day), busy, AP_STEER_EXEMPT and strong stations are not asked"
grep -q 'wl5-m req_beacon aa:00:00:00:00:04 7324000032000[1]ffffffffffff0008486f6d65204e6574020100$' "$ST/cli.log" \
  && ! grep -q 'bss_tm_req aa:00:00:00:00:04' "$ST/cli.log" \
  && ok "ap-steer: an 802.11k station is first asked what it hears (active beacon request on the other unit's channel, SSID filter), not moved yet" \
  || { no "ap-steer: 802.11k station not measured first"; grep ':04' "$ST/cli.log"; }
grep -q 'wl5-m set_neighbor 06:aa:bb:cc:11:11 ssid=486f6d65204e6574 nr=06aabbcc11118f00000073240' "$ST/cli.log" \
  && grep -q 'wl24-m set_neighbor 06:aa:bb:cc:11:12 ' "$ST/cli.log" && ! grep -q 'wl5-g set_neighbor' "$ST/cli.log" \
  && ok "ap-steer: the other unit's BSSes are 802.11k neighbors of every BSS with the same SSID (not the guest one)" \
  || { no "ap-steer: neighbor reports"; grep set_neighbor "$ST/cli.log"; }
# the beacon report says the other unit is 20 dB better -> asked to move there
evh() { printf '73240000000000000000000000%s00%s0000000000\n' "$(printf %02x $(( ($2 + 110) * 2 )))" "$(echo "$1" | tr -d :)"; }
{ echo "1250 wl5-m BEACON-RESP-RX aa:00:00:00:00:04 1 00 $(evh 94:00:00:00:00:01 -80)"; echo "1250 wl5-m BEACON-RESP-RX aa:00:00:00:00:04 1 00 $(evh 06:aa:bb:cc:11:11 -60)"; } > "$ST/state/events"
: > "$ST/cli.log"; stsay wl5-m aa:00:00:00:00:04 -80 12000 800; stround 1300 14:00 "$SB"
grep -q 'bss_tm_req aa:00:00:00:00:04 pref=1 abridged=1 valid_int=255 neighbor=06:aa:bb:cc:11:11,' "$ST/cli.log" \
  && grep -q '"event":"btm","mac":"aa:00:00:00:00:04".*it hears -60 dBm there, -80 dBm here' "$ST/db/history" \
  && ok "ap-steer: when the station hears the other unit AP_STEER_MARGIN dB better it is asked to move there (history says why)" \
  || { no "ap-steer: beacon report not used"; cat "$ST/cli.log"; tail -3 "$ST/out"; }
# it accepted and roamed: gone from here, behind a wired port = no disconnect, recorded as a roam
echo "1310 wl5-m BSS-TM-RESP aa:00:00:00:00:04 dialog_token=1 status_code=0 bss_termination_delay=0 target_bssid=06:aa:bb:cc:11:11" > "$ST/state/events"
printf '  1\taa:00:00:00:00:04\tno\t\t   0.10\n' >> "$ST/fdb"; stround 1330 14:00 "$SB"
grep -q '"event":"btm-answer","mac":"aa:00:00:00:00:04".*accepted' "$ST/db/history" && grep -q '"event":"roamed","mac":"aa:00:00:00:00:04".*no disconnect' "$ST/db/history" \
  && ok "ap-steer: the answer and the roam (without a disconnect) are in the history" || { no "ap-steer: roam not recorded"; tail -5 "$ST/db/history"; }
# a beacon report that shows no unit clearly better: left alone, not asked
rm -rf "$ST/state" "$ST/db"; fdbhead; : > "$ST/cli.log"
for n in 2000 2100; do stsay wl5-m aa:00:00:00:00:04 -80 100 700; stround $n 14:00 "$SB"; done
{ echo "2150 wl5-m BEACON-RESP-RX aa:00:00:00:00:04 1 00 $(evh 94:00:00:00:00:01 -78)"; echo "2150 wl5-m BEACON-RESP-RX aa:00:00:00:00:04 1 00 $(evh 06:aa:bb:cc:11:11 -74)"; } > "$ST/state/events"
for n in 2200 2300 2400; do stsay wl5-m aa:00:00:00:00:04 -80 100 800; stround $n 14:00 "$SB"; done
for n in 2500 2600; do stsay wl5-m aa:00:00:00:00:04 -80 100 800; stround $n 02:00 "$SB AP_STEER_QUIET_IDLE=60"; done
! grep -q 'bss_tm_req\|deny_acl' "$ST/cli.log" && grep -q '"event":"stay","mac":"aa:00:00:00:00:04".*best other -74 dBm, here -78 dBm' "$ST/db/history" \
  && ok "ap-steer: hears no unit AP_STEER_MARGIN dB better -> left alone, not asked, not disconnected at night" || { no "ap-steer: moved without a better unit"; cat "$ST/cli.log"; }
# a station that never answers beacon requests is treated as one without 802.11k (it decides itself)
rm -rf "$ST/state" "$ST/db"; : > "$ST/cli.log"
for n in 3000 3100 3300 3500 3700; do stsay wl5-m aa:00:00:00:00:04 -80 100 $((n - 2300)); stround $n 14:00 "$SB AP_STEER_BTM_EVERY=60"; done
grep -q '"event":"measure".*did not answer' "$ST/db/history" && grep -q 'bss_tm_req aa:00:00:00:00:04' "$ST/cli.log" \
  && ok "ap-steer: no beacon report answer -> asked to move anyway, the station measures itself" || { no "ap-steer: silent 802.11k station stuck"; cat "$ST/cli.log"; }
# the same silent 802.11k station also listed on the 2.4 GHz BSS (a stale entry with an OLDER association): it is still
# "without 802.11k" after the first unanswered request, not a new association every round (was: a beacon request on
# both bands every AP_STEER_INTERVAL for hours, live 2026-12-07 on b2:6e:d8:..)
rm -rf "$ST/state" "$ST/db"; : > "$ST/cli.log"
for n in 3000 3100 3300 3500 3700 3900 4100 4300; do stsay wl5-m aa:00:00:00:00:04 -80 100 $((n - 2300)); stsay wl24-m aa:00:00:00:00:04 -85 100 $((n - 1000))
  stround $n 14:00 "$SB AP_STEER_BTM_EVERY=60"; done
nq=$(grep -c 'req_beacon aa:00:00:00:00:04' "$ST/cli.log"); nd=$(grep -c '"event":"measure","mac":"aa:00:00:00:00:04".*did not answer' "$ST/db/history")
[ "$nq" -le 2 ] && [ "$nd" -le 2 ] \
  && ok "ap-steer: a silent 802.11k station on two BSSs at once (stale entry) is not re-measured every round ($nq requests, $nd verdicts in 8 rounds)" \
  || { no "ap-steer: silent station on two BSSs re-measured every round ($nq requests, $nd 'did not answer' in 8 rounds)"; grep ':04' "$ST/cli.log" | head; }
# quiet hours: the last resort
rm -rf "$ST/state" "$ST/db"; fdbhead; : > "$ST/cli.log"; NB="$SB AP_STEER_QUIET_IDLE=300"
echo "$BTM" > "$ST/sta/aa:00:00:00:00:07"; echo "$BTM" > "$ST/sta/aa:00:00:00:00:08"; echo "$BTM" > "$ST/sta/aa:00:00:00:00:0a"
for n in 4000 4100 4200 4300 4400 4500 4600 4700 4800; do
  stsay wl5-m aa:00:00:00:00:01 -80 100 900                 # legacy, idle
  stsay wl5-m aa:00:00:00:00:09 -80 $(( n > 4600 ? 460000000 : n * 100000 )) 900   # legacy, traffic until 4600
  stsay wl5-m aa:00:00:00:00:07 -80 100 900                 # 802.11v, ignores the request
  stsay wl5-m aa:00:00:00:00:08 -80 100 900                 # 802.11v, declines: no suitable candidate
  stsay wl5-m aa:00:00:00:00:0a -80 100 900                 # 802.11v, "accepts" with THIS unit's BSS as the target (stays)
  [ $n = 4200 ] && printf '%s\n' "4150 wl5-m BSS-TM-RESP aa:00:00:00:00:08 dialog_token=1 status_code=7 bss_termination_delay=0" \
    "4150 wl5-m BSS-TM-RESP aa:00:00:00:00:0a dialog_token=1 status_code=0 bss_termination_delay=0 target_bssid=94:00:00:00:00:01" > "$ST/state/events"
  c=14:00; [ $n -ge 4400 ] && c=02:00; stround $n $c "$NB"; done
k() { grep -c "deny_acl ADD_MAC $1" "$ST/cli.log"; }
[ "$(k aa:00:00:00:00:01)" = 3 ] && [ "$(k aa:00:00:00:00:07)" = 3 ] && [ "$(k aa:00:00:00:00:08)" = 0 ] && [ "$(k aa:00:00:00:00:09)" = 0 ] \
  && [ "$(k aa:00:00:00:00:0a)" = 0 ] && grep -q '"event":"btm-answer","mac":"aa:00:00:00:00:0a".*stays on this access point' "$ST/db/history" \
  && [ -z "$(awk '$3 == "deny_acl" && $1 < 4400' "$ST/cli.log")" ] \
  && grep -q '"event":"kick","mac":"aa:00:00:00:00:07".*ignored the move request' "$ST/db/history" \
  && ok "ap-steer: in the quiet hours an idle station that ignored the request (or has no 802.11v) is refused on every BSS; one that declined, chose to stay (target = this unit) or had traffic, is not" \
  || { no "ap-steer: quiet-hour disconnects: 01=$(k aa:00:00:00:00:01) 07=$(k aa:00:00:00:00:07) 08=$(k aa:00:00:00:00:08) 09=$(k aa:00:00:00:00:09) 0a=$(k aa:00:00:00:00:0a)"; grep deny_acl "$ST/cli.log"; }
# at most once per AP_STEER_KICK_EVERY: it comes back, is left alone (RETRY 60 here), is weak again -> not disconnected again
for n in 4900 5000 5100 5200 5300 5400 5500; do stsay wl5-m aa:00:00:00:00:01 -80 100 $((n - 4850)); stround $n 02:00 "$NB AP_STEER_RETRY=60 AP_STEER_RETRY_MAX=60"; done
[ "$(k aa:00:00:00:00:01)" = 3 ] && ok "ap-steer: a device is disconnected at most once per AP_STEER_KICK_EVERY" || { no "ap-steer: kicked again: $(k aa:00:00:00:00:01)"; grep 'aa:00:00:00:00:01' "$ST/db/history" | tail -3; }
rm -rf "$ST/state" "$ST/db"; : > "$ST/cli.log"
for n in 6000 6100 6200 6300 6400 6500; do stsay wl5-m aa:00:00:00:00:01 -80 100 900; stround $n 02:00 "$NB AP_STEER_LEGACY=never"; done
for n in 6600 6700 6800 6900 7000; do stsay wl5-m aa:00:00:00:00:01 -80 100 900; stround $n 02:00 "$NB AP_STEER_KICK=never"; done
grep -q deny_acl "$ST/cli.log" && no "ap-steer: AP_STEER_LEGACY/KICK=never still disconnected" || ok "ap-steer: AP_STEER_LEGACY=never / AP_STEER_KICK=never: never disconnected"
for n in 7100 7200 7300 7400 7500; do stsay wl5-m aa:00:00:00:00:01 -80 100 900; stround $n 06:30 "$NB AP_STEER_QUIET=23:00-06:00"; done
for n in 7600 7700; do stsay wl5-m aa:00:00:00:00:01 -80 100 900; stround $n 23:30 "$NB AP_STEER_QUIET=23:00-06:00"; done
[ "$(k aa:00:00:00:00:01)" = 3 ] && [ -z "$(awk '$3 == "deny_acl" && $1 < 7600' "$ST/cli.log")" ] \
  && ok "ap-steer: AP_STEER_QUIET may wrap midnight (06:30 outside, 23:30 inside 23:00-06:00)" || { no "ap-steer: quiet window wrap"; cat "$ST/cli.log"; }
# a bad move is undone fast: a weak 802.11k station that just arrived from another unit is measured at once
rm -rf "$ST/state" "$ST/db"; : > "$ST/cli.log"; fdbhead; printf '  2\taa:00:00:00:00:04\tno\t\t   0.10\n' >> "$ST/fdb"
stsay wl24-m aa:00:00:00:00:06 -50 100 700; stround 8000 14:00 "$SB"; fdbhead
stsay wl5-m aa:00:00:00:00:04 -82 100 20; stround 8030 14:00 "$SB"
grep -q 'req_beacon aa:00:00:00:00:04' "$ST/cli.log" && ok "ap-steer: a weak station that just arrived from another unit is measured at once (no AP_STEER_AFTER wait)" \
  || { no "ap-steer: arrival not measured"; cat "$ST/cli.log"; tail -3 "$ST/out"; }
{ echo "8040 wl5-m BEACON-RESP-RX aa:00:00:00:00:04 1 00 $(evh 94:00:00:00:00:01 -82)"; echo "8040 wl5-m BEACON-RESP-RX aa:00:00:00:00:04 1 00 $(evh 06:aa:bb:cc:11:11 -63)"; } > "$ST/state/events"
stsay wl5-m aa:00:00:00:00:04 -82 100 50; stround 8060 14:00 "$SB"
grep -q 'bss_tm_req aa:00:00:00:00:04 .*neighbor=06:aa:bb:cc:11:11' "$ST/cli.log" && grep -q 'arrived from another unit' "$ST/db/history" \
  && ok "ap-steer: ... and asked straight back when it hears the other unit clearly better" || { no "ap-steer: bad move not undone"; cat "$ST/cli.log"; }
# answers reach ap-steer through ap-event (hostapd_cli -a)
rm -f "$ST/state/events"; AP_STEER_STATE=$ST/state AP_STEER_NOW=9000 sh "$O/usr/libexec/patronus/ap-event" wl5-m BSS-TM-RESP aa:00:00:00:00:02 dialog_token=3 status_code=7
grep -qx '9000 wl5-m BSS-TM-RESP aa:00:00:00:00:02 dialog_token=3 status_code=7' "$ST/state/events" && ok "ap-event: queues 802.11v/k answers for ap-steer" || { no "ap-event: answer not queued"; cat "$ST/state/events"; }
# status: the reason is right, and the JSON for the Wi-Fi page parses
stsay wl5-m aa:00:00:00:00:04 -82 100 80; stround 9100 14:00 "$SB"
python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert d['active'] and d['stations'] and d['peers'], d" "$ST/state/status.json" 2>"$ST/js.err" \
  && ok "ap-steer: status.json (Wi-Fi page) parses and lists peers + stations" || { no "ap-steer: status.json"; cat "$ST/state/status.json" "$ST/js.err"; }
AP_BOARD=$ST/board.sh AP_RENDER_OUT=$ST/run AP_STEER_STATE=$ST/state AP_STEER_DB=$ST/db AP_STEER_NOW=9100 AP_STEER_CLOCK=14:00 sh "$O/usr/libexec/patronus/ap-steer" status > "$ST/status" 2>&1 \
  && grep -q 'steering: on' "$ST/status" && grep -q 'last steps:' "$ST/status" && ok "ap-steer status runs on a unit with records" || { no "ap-steer status failed"; cat "$ST/status"; }
# two units, no ping-pong (quiet hours, legacy station): A disconnects a weak station, it lands on B even weaker, B sends
# it back, A then keeps it. Each unit moves a station at most once per AP_STEER_RETRY: at most one round trip per RETRY.
PP=$A/pp; rm -rf "$PP"; for u in a b; do mkdir -p "$PP/$u/run" "$PP/$u/dump"; printf 'interface=wl5-m\n' > "$PP/$u/run/ap5.conf"
  printf '#!/bin/sh\necho "$AP_STEER_NOW $6 $7" >> %s/%s/cli.log\n' "$PP" "$u" > "$PP/$u/cli"; chmod +x "$PP/$u/cli"; : > "$PP/$u/cli.log"; done
ppround() { # UNIT NOW
  printf '. %s\nAP_STEER=1 AP_STEER_AFTER=60 AP_STEER_BLOCK=30 AP_STEER_RETRY=3600 AP_STEER_QUIET_IDLE=60 AP_STEER_KICK_EVERY=1 %s\n' "$O/etc/patronus/board.sh" "${PPX:-}" > "$PP/$1/board.sh"
  AP_BOARD=$PP/$1/board.sh AP_RENDER_OUT=$PP/$1/run AP_STEER_STATE=$PP/$1/state AP_STEER_DB=$PP/$1/db AP_STEER_NOW=$2 AP_STEER_CLOCK=02:00 \
    AP_STEER_DUMP_DIR=$PP/$1/dump AP_STEER_FDB_FILE=$PP/$1/fdb AP_STEER_WIRED="1" AP_CLI=$PP/$1/cli sh "$O/usr/libexec/patronus/ap-steer" once >> "$PP/$1/out" 2>&1; }
pploop() { # END: the station between the two units from t=10000; trips = "unit@time" of every move
PM=aa:00:00:00:00:a1; loc=a; conn=700; trips=
for t in $(seq 10000 100 $1); do other=b; [ $loc = b ] && other=a
  sig=-75; [ $loc = b ] && sig=-82
  : > "$PP/$loc/dump/wl5-m"; : > "$PP/$other/dump/wl5-m"
  printf 'Station %s (on wl5-m)\n\trx bytes:\t100\n\ttx bytes:\t0\n\tsignal:  \t%s dBm\n\tsignal avg:\t%s dBm\n\tconnected time:\t%s seconds\n' \
    $PM $sig $sig $conn > "$PP/$loc/dump/wl5-m"
  printf 'port no\tmac addr\t\tis local?\tageing timer\n  7\t%s\tno\t\t   0.10\n' $PM > "$PP/$loc/fdb"
  printf 'port no\tmac addr\t\tis local?\tageing timer\n  1\t%s\tno\t\t   0.10\n' $PM > "$PP/$other/fdb"
  n=$(grep -c "ADD_MAC $PM" "$PP/$loc/cli.log"); ppround a $t; ppround b $t
  if [ "$(grep -c "ADD_MAC $PM" "$PP/$loc/cli.log")" -gt "$n" ]; then trips="$trips $loc@$t"; loc=$other; conn=95; else conn=$((conn + 100)); fi
done; }
pploop 21000
movesA=$(grep -c "ADD_MAC $PM" "$PP/a/cli.log"); movesB=$(grep -c "ADD_MAC $PM" "$PP/b/cli.log")
first=$(awk -v m=$PM '$2 == "ADD_MAC" && $3 == m && $1 < 13600' "$PP/a/cli.log" "$PP/b/cli.log" | wc -l)
case "$trips" in " a@"*" b@"*) ;; *) trips="BAD$trips";; esac
[ "$first" = 2 ] && [ "${trips#BAD}" = "$trips" ] && grep -q "$PM back (wl5-m, -75 dBm): came back: no better access point for it (time 1 in a row), left alone" "$PP/a/out" \
  && ok "ap-steer, two units: moved A->B, weaker on B, sent back once, then left alone on A (one round trip within AP_STEER_RETRY)" \
  || { no "ap-steer two units: moves $trips"; tail -5 "$PP/a/out" "$PP/b/out"; }
gap=$(for u in a b; do awk -v m=$PM '$2 == "ADD_MAC" && $3 == m { if (p != "" && $1 - p < 3600) print "'$u'", p, $1; p = $1 }' "$PP/$u/cli.log"; done)
[ -z "$gap" ] && [ "$movesA" -le 4 ] && [ "$movesB" -le 4 ] \
  && ok "ap-steer, two units over 11000 s: each unit moves the station at most once per AP_STEER_RETRY (A $movesA, B $movesB moves)" \
  || no "ap-steer two units: moves closer than AP_STEER_RETRY: $gap (A $movesA, B $movesB)"
# back-off: a station that keeps coming back (no better access point) is left alone twice as long each time, at most
# AP_STEER_RETRY_MAX: A's moves 3600, then 7200 s apart; with the maximum at 7200 the gaps stay 7200 (one outage per max)
agaps() { awk -v m=$PM '$2 == "ADD_MAC" && $3 == m { if (p != "") printf "%d ", int(($1 - p + 50) / 100) * 100; p = $1 }' "$PP/a/cli.log"; }
g=$(agaps); case "$g" in "3600 7200 "*) ok "ap-steer back-off: a returning station's hold doubles per return (A's moves $g s apart)";;
  *) no "ap-steer back-off: A's moves $g s apart (trips$trips)"; tail -3 "$PP/a/out";; esac
rm -rf "$PP"; for u in a b; do mkdir -p "$PP/$u/run" "$PP/$u/dump"; printf 'interface=wl5-m\n' > "$PP/$u/run/ap5.conf"
  printf '#!/bin/sh\necho "$AP_STEER_NOW $6 $7" >> %s/%s/cli.log\n' "$PP" "$u" > "$PP/$u/cli"; chmod +x "$PP/$u/cli"; : > "$PP/$u/cli.log"; done
PPX=AP_STEER_RETRY_MAX=7200 pploop 40000; g=$(agaps)
case "$g" in "3600 7200 7200 7200"*) ok "ap-steer back-off: capped at AP_STEER_RETRY_MAX (A's moves $g s apart)";;
  *) no "ap-steer back-off cap: A's moves $g s apart"; tail -3 "$PP/a/out";; esac
grep -q 'time 3 in a row' "$PP/a/out" && ok "ap-steer back-off: the log says how many times in a row" || no "ap-steer back-off: no 'time N in a row'"
# auto = only when another access point is known; 0 = off, and status says it is off by the setting
ST2=$A/st2; rm -rf "$ST2"; mkdir -p "$ST2/run" "$ST2/dump"; printf 'interface=wl24-m\nbssid=94:00:00:00:00:02\nssid=Home Net\n' > "$ST2/run/ap24.conf"
printf '#!/bin/sh\nc=$5; shift 5\ncase "$c" in sta) ;; *) echo "$c $*" >> %s/cli.log;; esac\n' "$ST2" > "$ST2/cli"; chmod +x "$ST2/cli"; : > "$ST2/cli.log"
printf 'port no\tmac addr\t\tis local?\tageing timer\n' > "$ST2/fdb"
s2() { printf '. %s\n%s\n' "$O/etc/patronus/board.sh" "$2" > "$ST2/board.sh"
  printf 'Station aa:00:00:00:00:07 (on wl24-m)\n\trx bytes:\t100\n\ttx bytes:\t0\n\tsignal avg:\t-80 dBm\n\tconnected time:\t900 seconds\n' > "$ST2/dump/wl24-m"
  AP_BOARD=$ST2/board.sh AP_RENDER_OUT=$ST2/run AP_STEER_STATE=$ST2/state AP_STEER_DB=$ST2/db AP_STEER_NOW=$1 AP_STEER_CLOCK=02:00 \
    AP_STEER_DUMP_DIR=$ST2/dump AP_STEER_FDB_FILE=$ST2/fdb AP_STEER_WIRED=1 AP_CLI=$ST2/cli sh "$O/usr/libexec/patronus/ap-steer" ${3:-once} >> "$ST2/out" 2>&1; }
for n in 3000 3100 3200 3300; do s2 $n "AP_STEER=auto AP_STEER_AFTER=60 AP_STEER_QUIET_IDLE=60"; done
grep -q 'deny_acl\|bss_tm_req' "$ST2/cli.log" && no "ap-steer auto: moved a station with no other access point known" || ok "ap-steer: AP_STEER=auto does nothing while no other access point is known"
echo "06:aa:bb:cc:11:12 2437 -60 none 20 0 Home_Net" > "$ST2/run/peers-24"
for n in 3400 3500; do s2 $n "AP_STEER=auto AP_STEER_AFTER=60 AP_STEER_QUIET_IDLE=60"; done
grep -q "ADD_MAC aa:00:00:00:00:07" "$ST2/cli.log" && ok "ap-steer: AP_STEER=auto steers once ap-coord heard a peer" || no "ap-steer auto with peers-24: nothing moved"
rm -rf "$ST2/state" "$ST2/db"; : > "$ST2/cli.log"
for n in 4000 4100 4200 4300; do s2 $n "AP_STEER=off AP_STEER_AFTER=60 AP_STEER_QUIET_IDLE=60"; done
[ -s "$ST2/cli.log" ] && grep -v set_neighbor "$ST2/cli.log" | grep . >/dev/null && no "ap-steer: AP_STEER=off still steered: $(cat "$ST2/cli.log")" || ok "ap-steer: AP_STEER=off turns it off"
: > "$ST2/out"; s2 4300 "AP_STEER=off" status
grep -q 'steering: idle (off: switched off in the settings' "$ST2/out" && ! grep -q 'no other access point' "$ST2/out" \
  && ok "ap-steer status: off by the setting says so (not 'no other access point known')" || { no "ap-steer status reason"; cat "$ST2/out"; }
grep -q '"reason":"off: switched off in the settings' "$ST2/state/status.json" && ok "ap-steer status.json: same reason for the Wi-Fi page" || { no "status.json reason"; cat "$ST2/state/status.json"; }
# 3c2. band steering (docs 12.18b): a station on this unit's 2.4 GHz that has shown 5 GHz is ASKED (802.11v) to move to
# this unit's 5 GHz BSS of the same SSID; never disconnected for it; once per AP_STEER_RETRY; works with AP_STEER=off
B3=$A/st3; rm -rf "$B3"; mkdir -p "$B3/dump" "$B3/run" "$B3/sta" "$B3/survey"
printf 'interface=wl5-m\nbssid=94:00:00:00:00:01\nssid=Home Net\nbss=wl5-g\nbssid=96:00:00:00:00:01\nssid=Guest\n' > "$B3/run/ap5.conf"
printf 'interface=wl24-m\nbssid=94:00:00:00:00:02\nssid=Home Net\nbss=wl24-g\nbssid=96:00:00:00:00:02\nssid=Guest\n' > "$B3/run/ap24.conf"
for i in wl5-m wl5-g; do printf 'state=ENABLED\nphy=phy0\nfreq=5180\nchannel=36\n' > "$B3/run/status-$i"; done
printf '#!/bin/sh\nif=$4; c=$5; shift 5\ncase "$c" in sta) cat %s/sta/"$1" 2>/dev/null;; status) cat %s/run/status-"$if" 2>/dev/null;; *) echo "$AP_STEER_NOW $if $c $*" >> %s/cli.log;; esac\n' \
  "$B3" "$B3" "$B3" > "$B3/cli"; chmod +x "$B3/cli"; : > "$B3/cli.log"; printf 'port no\tmac addr\t\tis local?\tageing timer\n' > "$B3/fdb"
srv() { printf 'Survey data from wl24-m\n\tfrequency:\t\t\t2412 MHz [in use]\n\tnoise:\t\t\t\t-95 dBm\n\tchannel active time:\t\t%s ms\n\tchannel busy time:\t\t%s ms\nSurvey data from wl24-m\n\tfrequency:\t\t\t2417 MHz\n\tchannel active time:\t\t99 ms\n\tchannel busy time:\t\t99 ms\n' "$1" "$2" > "$B3/survey/wl24-m"; }
bsay() { # IF MAC SIGNAL BYTES CONNECTED
  printf 'Station %s (on %s)\n\tinactive time:\t100 ms\n\trx bytes:\t%s\n\ttx bytes:\t0\n\tsignal:  \t%s dBm\n\tsignal avg:\t%s dBm\n\tconnected time:\t%s seconds\n' \
    "$2" "$1" "$4" "$3" "$3" "$5" >> "$B3/dump/$1"; }
bround() { # NOW CLOCK BOARD-EXTRA
  printf '. %s\n%s\n' "$O/etc/patronus/board.sh" "$3" > "$B3/board.sh"
  AP_BOARD=$B3/board.sh AP_RENDER_OUT=$B3/run AP_STEER_STATE=$B3/state AP_STEER_DB=$B3/db AP_STEER_NOW=$1 AP_STEER_CLOCK=$2 \
    AP_STEER_DUMP_DIR=$B3/dump AP_STEER_FDB_FILE=$B3/fdb AP_STEER_WIRED="1 2 3 4 5" AP_CLI=$B3/cli AP_STEER_SURVEY_DIR=$B3/survey \
    sh "$O/usr/libexec/patronus/ap-steer" once >> "$B3/out" 2>&1; rm -f "$B3/dump"/*; }
BTM='ext_capab=0400080000000040'; OC5='supp_op_classes=5151525354737476777c7d7e7f80'; OC24='supp_op_classes=51515354'
printf '%s\n%s\n' "$BTM" "$OC5" > "$B3/sta/bb:00:00:00:00:01"                                    # 802.11v, 5 GHz classes
printf '%s\n%s\n' "$BTM" "$OC24" > "$B3/sta/bb:00:00:00:00:02"                                   # 802.11v, 2.4 GHz only
printf '%s\n' "$OC5" > "$B3/sta/bb:00:00:00:00:03"                                               # no 802.11v
printf '%s\n%s\ncapability=0x1411\n' "$BTM" "$OC5" > "$B3/sta/bb:00:00:00:00:04"                 # 802.11v + 802.11k
printf '%s\n%s\ncapability=0x1411\n' "$BTM" "$OC5" > "$B3/sta/bb:00:00:00:00:05"                 # 802.11v + 802.11k
for m in 06 07 08 09; do printf '%s\n%s\n' "$BTM" "$OC5" > "$B3/sta/bb:00:00:00:00:$m"; done
BB="AP_STEER=off AP_STEER_MAX=8 AP_STEER_EXEMPT=bb:00:00:00:00:07"
for n in 1000 1030 1060; do b=$((n * 10)); srv $((n * 1000)) $((n * 300))
  bsay wl24-m bb:00:00:00:00:01 -45 "$b" 700; bsay wl24-m bb:00:00:00:00:02 -45 "$b" 700; bsay wl24-m bb:00:00:00:00:03 -45 "$b" 700
  bsay wl24-m bb:00:00:00:00:04 -45 "$b" 700; bsay wl24-m bb:00:00:00:00:05 -45 "$b" 700
  bsay wl24-m bb:00:00:00:00:06 -62 "$b" 700                         # not weak (-65), but below AP_BANDSTEER_SIGNAL -60
  bsay wl24-m bb:00:00:00:00:07 -45 "$b" 700                         # exempt
  bsay wl24-m bb:00:00:00:00:08 -45 $((n * 9000000)) 700             # busy (~72 Mbit/s)
  bsay wl24-g bb:00:00:00:00:09 -45 "$b" 700                         # guest SSID
  bsay wl5-m bb:00:00:00:00:0a -50 "$b" 700                          # already on 5 GHz
  bround $n 02:00 "$BB"; done
grep -q 'deny_acl' "$B3/cli.log" && no "band steering: disconnected a station: $(grep deny_acl "$B3/cli.log")" \
  || ok "band steering: never disconnects (quiet hours, AP_STEER=off for steering between units)"
[ "$(grep -c 'wl24-m bss_tm_req bb:00:00:00:00:01 pref=1 abridged=1 valid_int=255 neighbor=94:00:00:00:00:01,0x0000008f,115,36,9,0301ff$' "$B3/cli.log")" = 1 ] \
  && ok "band steering: an idle 802.11v station whose operating classes include 5 GHz is asked once to move to this unit's 5 GHz BSS of its SSID" \
  || { no "band steering: no/odd request for bb:01"; cat "$B3/cli.log"; tail -5 "$B3/out"; }
grep -q 'wl24-g bss_tm_req bb:00:00:00:00:09 .*neighbor=96:00:00:00:00:01,0x0000008f,115,36,' "$B3/cli.log" \
  && ok "band steering: the 5 GHz BSS named is the one with the station's SSID (guest -> guest)" || { no "band steering: guest SSID pair"; grep ':09' "$B3/cli.log"; }
grep -q 'bb:00:00:00:00:0[23678]\|bb:00:00:00:00:0a' "$B3/cli.log" \
  && no "band steering: asked a 2.4-only, legacy, weak-2.4, exempt, busy or 5 GHz station: $(grep 'bb:00:00:00:00:0[23678]\|bb:00:00:00:00:0a' "$B3/cli.log")" \
  || ok "band steering: 2.4 GHz-only, no-802.11v, 2.4 signal below AP_BANDSTEER_SIGNAL, exempt, busy and 5 GHz stations are not asked"
grep -q 'wl24-m req_beacon bb:00:00:00:00:04 7324000032000[1]ffffffffffff0008486f6d65204e6574020100$' "$B3/cli.log" && ! grep -q 'bss_tm_req bb:00:00:00:00:04' "$B3/cli.log" \
  && ok "band steering: an 802.11k station is first asked what it hears on this unit's 5 GHz channel (not moved yet)" \
  || { no "band steering: 802.11k station not measured first"; grep ':04' "$B3/cli.log"; }
grep -q 'wl24-m set_neighbor 94:00:00:00:00:01 ssid=486f6d65204e6574 nr=9400000000018f000000732409$' "$B3/cli.log" \
  && grep -q 'wl24-g set_neighbor 96:00:00:00:00:01 ' "$B3/cli.log" && ! grep -q 'wl5-. set_neighbor 94:00:00:00:00:02' "$B3/cli.log" \
  && ok "band steering: this unit's 5 GHz BSS is an 802.11k neighbor of its 2.4 GHz BSS of the same SSID" || { no "band steering: neighbor"; grep set_neighbor "$B3/cli.log"; }
# beacon reports: 04 hears our 5 GHz at -60 (asked to move), 05 at -80 (stays, left alone)
bev() { printf '73240000000000000000000000%s00%s0000000000\n' "$(printf %02x $(( ($2 + 110) * 2 )))" "$(echo "$1" | tr -d :)"; }
{ echo "1070 wl24-m BEACON-RESP-RX bb:00:00:00:00:04 1 00 $(bev 94:00:00:00:00:01 -60)"; echo "1070 wl24-m BEACON-RESP-RX bb:00:00:00:00:05 1 00 $(bev 94:00:00:00:00:01 -80)"; } > "$B3/state/events"
: > "$B3/cli.log"; for m in 04 05; do bsay wl24-m bb:00:00:00:00:$m -45 10700 800; done; srv 1090000 327000; bround 1090 14:00 "$BB"
grep -q 'wl24-m bss_tm_req bb:00:00:00:00:04 .*neighbor=94:00:00:00:00:01,' "$B3/cli.log" && ! grep -q 'bss_tm_req bb:00:00:00:00:05' "$B3/cli.log" \
  && grep -q '"event":"band-btm","mac":"bb:00:00:00:00:04".*it hears it at -60 dBm' "$B3/db/history" \
  && grep -q '"event":"band-stay","mac":"bb:00:00:00:00:05".*-80 dBm only' "$B3/db/history" \
  && ok "band steering: asked to move only when it hears this unit's 5 GHz at AP_BANDSTEER_MIN5 or better; otherwise left alone (history says why)" \
  || { no "band steering: beacon report decision"; cat "$B3/cli.log"; grep 'bb:00:00:00:00:0[45]' "$B3/db/history"; }
# its answer: status 0 with this unit's 5 GHz as the target is a move, not "chose to stay"
echo "1100 wl24-m BSS-TM-RESP bb:00:00:00:00:04 dialog_token=1 status_code=0 bss_termination_delay=0 target_bssid=94:00:00:00:00:01" > "$B3/state/events"
bsay wl24-m bb:00:00:00:00:04 -45 10700 810; bround 1120 14:00 "$BB"
grep -q '"event":"btm-answer","mac":"bb:00:00:00:00:04".*accepted the move request, roaming to 94:00:00:00:00:01' "$B3/db/history" \
  && ok "band steering: an accept naming this unit's other band counts as accepted (not 'stays here')" || { no "band steering: answer"; grep 'btm-answer' "$B3/db/history"; }
# 01 moves to 5 GHz (recorded), comes back to 2.4 GHz: left alone for AP_STEER_RETRY; not asked again before
: > "$B3/cli.log"; bsay wl5-m bb:00:00:00:00:01 -50 20000 30; bround 1150 14:00 "$BB"
grep -q '"event":"band-moved","mac":"bb:00:00:00:00:01"' "$B3/db/history" && ok "band steering: the move to 5 GHz is in the history" || { no "band steering: move not recorded"; tail -3 "$B3/db/history"; }
for n in 2000 2100 2200; do bsay wl24-m bb:00:00:00:00:01 -45 30000 $((n - 1900)); bround $n 14:00 "$BB AP_STEER_RETRY=3600"; done
grep -q '"event":"band-back","mac":"bb:00:00:00:00:01".*time 1 in a row): not asked again for 3600 s' "$B3/db/history" && ! grep -q 'bss_tm_req bb:00:00:00:00:01' "$B3/cli.log" \
  && ok "band steering: a station back on 2.4 GHz is not asked again for AP_STEER_RETRY" || { no "band steering: back"; cat "$B3/cli.log"; grep ':01' "$B3/db/history" | tail -3; }
for n in 5800 5900 6000; do bsay wl24-m bb:00:00:00:00:01 -45 30000 $((n - 1900)); bround $n 14:00 "$BB AP_STEER_RETRY=3600"; done
[ "$(grep -c 'bss_tm_req bb:00:00:00:00:01' "$B3/cli.log")" = 1 ] && ok "band steering: ... and asked again (once) after the hold" || { no "band steering: after hold"; cat "$B3/cli.log"; }
# seen on 5 GHz before = has 5 GHz, even without operating classes
printf '%s\n' "$BTM" > "$B3/sta/bb:00:00:00:00:0a"; : > "$B3/cli.log"
for n in 7000 7030 7060; do bsay wl24-m bb:00:00:00:00:0a -45 100 700; bround $n 14:00 "$BB"; done
grep -q 'wl24-m bss_tm_req bb:00:00:00:00:0a ' "$B3/cli.log" && ok "band steering: a station seen on this unit's 5 GHz before counts as 5 GHz-capable" || { no "band steering: seen5"; cat "$B3/db/seen5"; }
# busy gate, off switch
rm -rf "$B3/state" "$B3/db"; : > "$B3/cli.log"
for n in 8000 8030 8060; do srv $((n * 1000)) $((n * 300)); bsay wl24-m bb:00:00:00:00:01 -45 100 700; bround $n 14:00 "$BB AP_BANDSTEER_BUSY=50"; done
grep -q 'bss_tm_req' "$B3/cli.log" && no "band steering: asked although the 2.4 GHz channel was 30% busy (needs 50)" || ok "band steering: not below AP_BANDSTEER_BUSY (2.4 GHz channel 30% busy, needs 50)"
for n in 8090 8120 8150 8180 8210; do srv $((n * 1000)) $((8060000 * 3 / 10 + (n - 8060) * 900)); bsay wl24-m bb:00:00:00:00:01 -45 100 700; bround $n 14:00 "$BB AP_BANDSTEER_BUSY=50"; done
grep -q 'bss_tm_req bb:00:00:00:00:01' "$B3/cli.log" && ok "band steering: asked once the 2.4 GHz channel is busier than AP_BANDSTEER_BUSY" || { no "band steering: busy gate never opened"; cat "$B3/state/survey"; }
rm -rf "$B3/state" "$B3/db"; : > "$B3/cli.log"
for n in 9000 9030 9060; do bsay wl24-m bb:00:00:00:00:01 -45 100 700; bround $n 14:00 "$BB AP_BANDSTEER=off"; done
grep -q 'bss_tm_req\|req_beacon' "$B3/cli.log" && no "band steering: AP_BANDSTEER=off still asked" || ok "band steering: AP_BANDSTEER=off turns it off"
for n in 9100 9130; do bsay wl24-m bb:00:00:00:00:01 -45 100 700; bround $n 14:00 "$BB"; done
python3 -c "import json,sys; d=json.load(open(sys.argv[1])); b=d['band']; assert b['on'] and b['pairs'][0]['bss5']=='wl5-m' and b['busy24']>=0 and d['stations'][0]['has_5ghz'], d" "$B3/state/status.json" 2>"$B3/js.err" \
  && ok "band steering: status.json (Wi-Fi page) shows the band pairs, 2.4 GHz busy % and each station's 5 GHz capability" || { no "band steering: status.json"; cat "$B3/state/status.json" "$B3/js.err"; }
AP_BOARD=$B3/board.sh AP_RENDER_OUT=$B3/run AP_STEER_STATE=$B3/state AP_STEER_DB=$B3/db AP_STEER_NOW=9130 AP_CLI=$B3/cli sh "$O/usr/libexec/patronus/ap-steer" status > "$B3/status" 2>&1
grep -q 'band steering (2.4 -> 5 GHz of this unit): on' "$B3/status" && grep -q 'wl24-m -> wl5-m (94:00:00:00:00:01, channel 36)' "$B3/status" \
  && ok "ap-steer status: band steering state and the 2.4 -> 5 GHz pairs" || { no "ap-steer status band"; cat "$B3/status"; }
# the hostapd config: 802.11v/k on by default, off by setting, never 802.11r
aprender kv "$TWO"
[ "$(grep -c '^bss_transition=1$' "$A/kv/ap5.conf")" = 2 ] && [ "$(grep -c '^rrm_neighbor_report=1$' "$A/kv/ap24.conf")" = 2 ] \
  && [ "$(grep -c '^rrm_beacon_report=1$' "$A/kv/ap5.conf")" = 2 ] && ! grep -q '^wnm_sleep_mode\|^ieee80211r\|^mobility_domain' "$A/kv/ap5.conf" "$A/kv/ap24.conf" \
  && ok "ap: every BSS gets 802.11v BSS transition + 802.11k neighbor/beacon reports, no WNM sleep, never 802.11r" \
  || { no "ap: 802.11v/k lines"; grep -n 'bss_transition\|rrm_\|wnm\|80211r' "$A/kv/ap5.conf"; }
aprender kv0 "$TWO
AP_BSS_TRANSITION=0 AP_RRM=0 AP_WNM_SLEEP=1"
! grep -q '^bss_transition\|^rrm_' "$A/kv0/ap5.conf" && [ "$(grep -c '^wnm_sleep_mode=1$' "$A/kv0/ap5.conf")" = 2 ] \
  && ok "ap: AP_BSS_TRANSITION=0 / AP_RRM=0 / AP_WNM_SLEEP=1 are honoured" || { no "ap: 802.11v/k settings ignored"; grep -n 'bss_transition\|rrm_\|wnm' "$A/kv0/ap5.conf"; }
# the time zone of every hour setting comes from AP_TZ
[ "$(sh -c ". $O/etc/patronus/board.sh; echo \$TZ")" = UTC0 ] && grep -q '^export TZ="${AP_TZ:-UTC0}"$' "$O/etc/patronus/board.sh" \
  && ok "board.sh: TZ is exported from AP_TZ (default UTC0)" || no "board.sh: TZ not exported"
for c in 1:+ 6:+ 7:+ 8:- 11:- auto:+; do ch=${c%%:*}; dir=${c#*:}
  aprender h24$ch "$TWO
AP_CHAN24=$ch AP_HT24=40"
  case "$(s24 h24$ch ht_capab)" in "[HT40$dir][LDPC]"*) ok "ap: 2.4 GHz ch $ch / 40 MHz -> HT40$dir";; *) no "ap: 2.4 GHz ch $ch / 40 MHz: $(s24 h24$ch ht_capab)";; esac; done
aprender h24x "$TWO
AP_CHAN24=14"
[ "$(s24 h24x channel)" = 0 ] && grep -q 'AP_CHAN24=14 is not a 2.4 GHz channel' "$A/h24x.out" && case "$(s24 h24x ht_capab)" in "[LDPC]"*) true;; *) false;; esac \
  && ok "ap: an invalid 2.4 GHz channel falls back to auto (with a message); 20 MHz writes no HT40 flag" || no "ap: AP_CHAN24=14 not handled"
aprender bad "$TWO
AP_CHAN5=150"
[ "$(seg bad channel)" = 0 ] && grep -q 'not a 5 GHz channel' "$A/bad.out" && ok "ap: an off-raster 5 GHz channel falls back to auto, with a message" || no "ap: AP_CHAN5=150 not handled"
# client isolation per SSID (the Wi-Fi page's "isolate clients"): ISOLATE_<id>=1 -> ap_isolate=1 on that SSID's BSSes only;
# values the web UI writes with shell quoting (spaces, quotes) reach hostapd unchanged
aprender iso "AP_SSIDS=\"m g\"
SSID_m='Main 9 3/4' KEY_m='it'\\''s a key' SEC_m=wpa2
SSID_g=Guest KEY_g=guestkey99 ISOLATE_g=1"
iso5=$(awk '/^ssid=/{s=$0} /^ap_isolate=/{print s" "$0}' "$A/iso/ap5.conf" 2>/dev/null | tr '\n' '|')
[ "$iso5" = "ssid=Main 9 3/4 ap_isolate=0|ssid=Guest ap_isolate=1|" ] && grep -qx "wpa_passphrase=it's a key" "$A/iso/ap24.conf" \
  && ok "ap: ISOLATE_<id>=1 isolates only that SSID; quoted SSID/key values pass through" || { no "ap: isolation/quoting wrong: $iso5"; cat "$A/iso.out"; }
# 802.11ax: ON by default with OpenWrt 25.12's radio settings for this board (a bare ieee80211ax=1 without them left
# phones in power save with 50-100 % downstream loss); AP_HE=0 turns it off on both radios, VHT 80 MHz stays complete
aprender he1 "$TWO
AP_CHAN5=149 AP_HT5=80"
c5="$A/he1/ap5.conf"; c24="$A/he1/ap24.conf"
cnt() { grep -c "^$1" "$2" 2>/dev/null; }
if [ "$(seg he1 ieee80211ax)" = 1 ] && grep -q '^ieee80211ax=1' "$c24" && [ "$(seg he1 he_oper_centr_freq_seg0_idx)" = 155 ] \
  && [ "$(seg he1 he_oper_chwidth)" = 1 ]; then ok "ap: 802.11ax on by default on both radios, HE centre channel set"
else no "ap: default HE state wrong: $(grep -hE '^(ieee80211ax|he_oper)' "$c5" "$c24" | tr '\n' ' ')"; cat "$A/he1.out"; fi
heok=1
for f in "$c5" "$c24"; do
  for k in he_su_beamformer=1 he_su_beamformee=1 he_mu_beamformer=1 he_spr_sr_control=3 he_default_pe_duration=4 \
           he_rts_threshold=1023 he_mu_edca_ac_be_aifsn=8 he_mu_edca_ac_bk_aifsn=15 he_mu_edca_ac_vi_ecwmax=7 \
           he_mu_edca_ac_vo_timer=255 beacon_int=100 stationary_ap=1; do grep -qx "$k" "$f" || { heok=0; echo "  missing $k in ${f##*/}"; }; done
  col=$(sed -n 's/^he_bss_color=//p' "$f"); [ -n "$col" ] && [ "$col" -ge 1 ] && [ "$col" -le 63 ] || { heok=0; echo "  he_bss_color=$col in ${f##*/}"; }
  [ "$(cnt he_bss_color= "$f")" = 1 ] || heok=0
done
[ $heok = 1 ] && ok "ap: HE beamforming, BSS color 1-63, spatial reuse, PE 16 us, RTS off and MU EDCA on both radios" \
  || no "ap: HE radio settings incomplete (see above)"
[ "$(sed -n 's/^he_bss_color=//p' "$c5")" != "$(sed -n 's/^he_bss_color=//p' "$c24")" ] && ok "ap: the two radios get different BSS colors" \
  || no "ap: both radios have the same BSS color"
case "$(seg he1 ht_capab)" in "[HT40+][LDPC][SHORT-GI-20][SHORT-GI-40][TX-STBC][RX-STBC1]"*) v=1;; *) v=0;; esac
grep -q '^vht_capab=\[RXLDPC\]\[SHORT-GI-80\].*\[SU-BEAMFORMER\]' "$c5" || v=0
grep -qx 'ht_capab=\[LDPC\]\[SHORT-GI-20\]\[SHORT-GI-40\]\[TX-STBC\]\[RX-STBC1\]\[DSSS_CCK-40\]' "$c24" || v=0
grep -qx 'basic_rates=60 120 240' "$c24" && ! grep -qE '^supported_rates=(.* )?(10|20|55|110)( |$)' "$c24" || v=0
[ $v = 1 ] && ok "ap: the board's HT/VHT capabilities are written, 2.4 GHz without 802.11b rates" \
  || no "ap: ht/vht capabilities: $(grep -hE '^(ht_capab|vht_capab|basic_rates|supported_rates)' "$c5" "$c24" | tr '\n' ' ')"
# every BSS (2 SSIDs x 2 radios): own control socket, U-APSD advertised, low-ACK disassoc, inactivity poll
b=1; for f in "$c5" "$c24"; do
  for k in ctrl_interface=/run/hostapd uapsd_advertisement_enabled=1 disassoc_low_ack=1 skip_inactivity_poll=0 ap_max_inactivity=3600; do
    [ "$(grep -cx "$k" "$f")" = 2 ] || { b=0; echo "  $k: $(grep -cx "$k" "$f") of 2 BSS in ${f##*/}"; }; done; done
[ $b = 1 ] && ok "ap: every BSS has its control socket, U-APSD, low-ACK disassociation and the inactivity poll" \
  || no "ap: per-BSS settings missing (see above)"
aprender he0 "$TWO
AP_CHAN5=149 AP_HT5=80 AP_HE=0"
if [ "$(seg he0 ieee80211ax)" = 0 ] && grep -q '^ieee80211ax=0' "$A/he0/ap24.conf" && ! grep -q '^he_' "$A/he0/ap5.conf" "$A/he0/ap24.conf" \
  && [ "$(seg he0 vht_oper_centr_freq_seg0_idx)" = 155 ] && [ "$(seg he0 vht_oper_chwidth)" = 1 ] && [ "$(seg he0 ieee80211ac)" = 1 ]; then
  ok "ap: AP_HE=0 turns 802.11ax off on both radios (no he_* lines), VHT 80 MHz centre kept"
else no "ap: AP_HE=0 not rendered: $(grep -hE '^(ieee80211ax|ieee80211ac|he_|vht_oper)' "$A/he0/ap5.conf" "$A/he0/ap24.conf" | tr '\n' ' ')"; cat "$A/he0.out"; fi
aprender w20 "$TWO
AP_CHAN5=36 AP_HT5=20"
[ "$(grep -c '^ht_capab=' "$A/w20/ap5.conf")" = 1 ] && case "$(seg w20 ht_capab)" in "[LDPC]"*) true;; *) false;; esac \
  && ok "ap: 20 MHz on 5 GHz still writes one ht_capab line with the board's capabilities" || no "ap: 20 MHz ht_capab: $(grep '^ht_capab' "$A/w20/ap5.conf" | tr '\n' ' ')"
# ap-event: a station that joins one radio is dropped (without a frame) from the other radio's BSSes that still list it
E=$W/apev; mkdir -p "$E/ctrl" "$E/bin"
if command -v python3 >/dev/null 2>&1; then
  for i in wl24-m wl5-m wl5-g; do python3 -c "import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])" "$E/ctrl/$i"; done
  # fake hostapd_cli: wl24-m and wl5-g list the station, wl5-m is where it just connected
  cat > "$E/bin/hostapd_cli" <<'EOF'
#!/bin/sh
while [ $# -gt 0 ]; do case "$1" in -p) shift 2;; -i) i=$2; shift 2;; *) break;; esac; done
echo "$i $*" >> "$APEV_LOG"
[ "$1" = sta ] && case "$i" in wl24-m|wl5-g) echo "$2"; echo flags=[AUTH][ASSOC];; *) echo FAIL;; esac
exit 0
EOF
  chmod +x "$E/bin/hostapd_cli"; : > "$E/log"
  # fake sysfs: wl5-* on phy0 (5 GHz), wl24-* on phy1 (2.4 GHz)
  for i in wl24-m:phy1 wl5-m:phy0 wl5-g:phy0; do mkdir -p "$E/net/${i%%:*}/phy80211"; echo "${i#*:}" > "$E/net/${i%%:*}/phy80211/name"; done
  APEV_LOG=$E/log AP_CTRL=$E/ctrl AP_CLI=$E/bin/hostapd_cli AP_SYSNET=$E/net sh "$O/usr/libexec/patronus/ap-event" wl5-m AP-STA-CONNECTED 02:11:22:33:44:55
  grep -qx 'wl24-m deauthenticate 02:11:22:33:44:55 tx=0' "$E/log" && ! grep -q '^wl5-g deauthenticate' "$E/log" \
    && ! grep -q '^wl5-m deauthenticate' "$E/log" \
    && ok "ap-event: a station that joined one radio is removed (tx=0) from the other radio's BSS that lists it, never from a BSS of its own radio" \
    || { no "ap-event: wrong removals"; cat "$E/log"; }
  : > "$E/log"; rm -rf "$E/net/wl24-m"
  APEV_LOG=$E/log AP_CTRL=$E/ctrl AP_CLI=$E/bin/hostapd_cli AP_SYSNET=$E/net sh "$O/usr/libexec/patronus/ap-event" wl5-m AP-STA-CONNECTED 02:11:22:33:44:55
  ! grep -q 'deauthenticate' "$E/log" && ok "ap-event: a BSS whose radio is unknown is never touched" || { no "ap-event: removed from a BSS of unknown radio"; cat "$E/log"; }
  : > "$E/log"
  APEV_LOG=$E/log AP_CTRL=$E/ctrl AP_CLI=$E/bin/hostapd_cli AP_SYSNET=$E/net sh "$O/usr/libexec/patronus/ap-event" wl5-m AP-STA-DISCONNECTED 02:11:22:33:44:55
  [ ! -s "$E/log" ] && ok "ap-event: other events change nothing" || { no "ap-event: acted on AP-STA-DISCONNECTED"; cat "$E/log"; }
else sk "ap-event (no python3 to create the control sockets)"; fi
# ap-event: the post-roam nudge (docs 12.18c): the station is told where the gateway is, and only that station, from this unit's own tables
N=$W/nudge; mkdir -p "$N"
cat > "$N/ip" <<'EOF'
#!/bin/sh
case "$*" in
  "route show default") echo "default via 192.168.77.1 dev br-lan";;
  "neigh show 192.168.77.1 dev br-lan") echo "${GWNEIGH:-192.168.77.1 lladdr 94:00:00:00:00:01 STALE}";;
  "-6 neigh show dev br-lan") echo "${R6NEIGH:-fe80::9400:ff:fe00:1 lladdr 94:00:00:00:00:01 router REACHABLE}"; echo "fe80::1234 lladdr 02:99:99:99:99:99 STALE";;
  "-4 neigh show dev br-lan") echo "192.168.77.50 lladdr 02:11:22:33:44:55 REACHABLE";;
esac
EOF
printf '#!/bin/sh\necho "$@" >> %s/calls\n' "$N" > "$N/bin"; chmod +x "$N/ip" "$N/bin"
nudge() { : > "$N/calls"; env AP_IP=$N/ip AP_L2_NUDGE_BIN=$N/bin AP_CTRL=$N/none AP_CLI=true AP_SYSNET=$N/none "$@" sh "$O/usr/libexec/patronus/ap-event" wl5-m AP-STA-CONNECTED 02:11:22:33:44:55; sleep 1; }
nudge
[ "$(wc -l < "$N/calls")" = 3 ] && ! awk '!/^l2-nudge --iface br-lan --station 02:11:22:33:44:55 --gw-ip 192.168.77.1 --gw-mac 94:00:00:00:00:01 --router6 fe80::9400:ff:fe00:1 --router6-mac 94:00:00:00:00:01 --station-ip 192.168.77.50$/' "$N/calls" | grep . >/dev/null \
  && ok "ap-event: a roam is followed (0, 100, 300 ms) by an l2-nudge to THAT station only, with the gateway and router taken from this unit's own default route and neighbour table" || { no "ap-event nudge arguments"; cat "$N/calls"; }
# first nudge from the cache ap-steer keeps (no lookup before it), later ones with the station's IP; a stale cache falls back to the lookup
cache() { echo "$(date +%s) $1" > "$N/run/gw-cache"; }; mkdir -p "$N/run"
cache "192.168.77.1 94:00:00:00:00:01 fe80::9400:ff:fe00:1 94:00:00:00:00:01"; nudge AP_RENDER_OUT=$N/run
[ "$(wc -l < "$N/calls")" = 3 ] && ! head -1 "$N/calls" | grep -e '--station-ip' >/dev/null && head -1 "$N/calls" | grep -e '--gw-mac 94:00:00:00:00:01 --router6 fe80::9400:ff:fe00:1' >/dev/null && [ "$(grep -c -e '--station-ip 192.168.77.50' "$N/calls")" = 2 ] \
  && ok "ap-event: the first nudge is sent from ap-steer's cached gateway data before any lookup (no station IP), two more follow with the station's IP" || { no "ap-event: cached first nudge"; cat "$N/calls"; }
echo "1000 192.168.77.1 94:00:00:00:00:01 - -" > "$N/run/gw-cache"; nudge AP_RENDER_OUT=$N/run
[ "$(grep -c -e '--station-ip 192.168.77.50' "$N/calls")" = 3 ] && ok "ap-event: a stale gateway cache (older than 120 s) is not used: the lookup path sends all three" || { no "ap-event: stale cache used"; cat "$N/calls"; }
rm -f "$N/run/gw-cache"
# ap-steer keeps that cache, refreshes the gateway's neighbour entry, resolves a missing one at once
cat > "$N/ping" <<'EOF'
#!/bin/sh
echo "$@" >> "$PINGLOG"
EOF
chmod +x "$N/ping"; : > "$N/pings"; rm -rf "$ST/state" "$ST/db"; fdbhead
PINGLOG=$N/pings AP_IP=$N/ip AP_PING=$N/ping stround 30000 14:00 "$SB"; sleep 0.3
[ "$(cut -d' ' -f2- "$ST/run/gw-cache")" = "192.168.77.1 94:00:00:00:00:01 fe80::9400:ff:fe00:1 94:00:00:00:00:01" ] && grep -e '-c 1 -W 1 192.168.77.1' "$N/pings" >/dev/null \
  && ok "ap-steer: keeps the gateway data for ap-event (default route + neighbour table) in gw-cache and pings the gateway every round to keep its entry alive" || { no "ap-steer: gw-cache"; cat "$ST/run/gw-cache"; cat "$N/pings"; }
: > "$N/pings"; GWNEIGH="192.168.77.1 FAILED" PINGLOG=$N/pings AP_IP=$N/ip AP_PING=$N/ping stround 30100 14:00 "$SB"
[ "$(cut -d' ' -f3 "$ST/run/gw-cache")" = - ] && grep -e '-c 1 -W 1 192.168.77.1' "$N/pings" >/dev/null && ok "ap-steer: a missing gateway entry is resolved with a ping at once and recorded as unknown (-) while it is not there" || { no "ap-steer: missing gateway entry"; cat "$ST/run/gw-cache" "$N/pings"; }
PINGLOG=$N/pings AP_IP=$N/ip AP_PING=$N/ping stround 30200 14:00 "$SB AP_L2_NUDGE=0"; [ ! -e "$ST/run/gw-cache" ] && ok "ap-steer: AP_L2_NUDGE=0 removes the cache" || no "ap-steer: cache kept with AP_L2_NUDGE=0"
nudge AP_L2_NUDGE=0; [ ! -s "$N/calls" ] && ok "ap-event: AP_L2_NUDGE=0 switches the nudge off" || no "ap-event: nudge although AP_L2_NUDGE=0"
nudge GWNEIGH="192.168.77.1 FAILED" R6NEIGH="fe80::1 lladdr 94:00:00:00:00:01 REACHABLE"; [ ! -s "$N/calls" ] && ok "ap-event: no known gateway (neighbour FAILED, router entry without the router flag) = no frame" || { no "ap-event: nudged without gateway data"; cat "$N/calls"; }
nudge GWNEIGH="192.168.77.1 FAILED"; if grep -e '--gw-ip' "$N/calls" >/dev/null; then no "ap-event: gave a failed gateway neighbour"; else grep -e '--router6 fe80::9400:ff:fe00:1' "$N/calls" >/dev/null && ok "ap-event: only the data this unit really has is sent (router known, IPv4 gateway failed: IPv6 only)" || no "ap-event: v6-only nudge missing"; fi
grep -q 'hostapd_cli -B .* -a /usr/libexec/patronus/ap-event' "$O/usr/libexec/patronus/ap" && [ -x "$O/usr/libexec/patronus/ap-event" ] \
  && ok "ap: start runs ap-event for every BSS (executable)" || no "ap: ap-event not wired into start, or not executable"
grep -q centr_freq "$A/two/ap24.conf" && no "ap: 2.4 GHz config got a 5 GHz centre channel" || ok "ap: 2.4 GHz config has no VHT/HE centre channel"
[ "$(stat -c %a "$A/two/ap5.conf")" = 600 ] && ok "ap: config is 0600 (holds the keys)" || no "ap: config mode $(stat -c %a "$A/two/ap5.conf")"

# 3c3. active steering (docs 12.18c): a station IN USE that stays poor is moved within seconds when another unit is clearly
# better. Recorded traces, one pass every 5 s (the loop's full round every 30 s), many stations in one run: 11 = Ron's case
# (walks away from the unit, accepts the request), 12 = ignores the request, 13 = declines (no suitable candidate), 14 = the
# other unit is not clearly better, 15 = no 802.11k but moving, 16 = poor but idle and still, 17-19 = no 802.11v (17: proof of a
# much better unit, 18: not much better, 19: the other unit hears it too weakly), 1a = exempt, 1b = strong, 1c = sent here
# by the other unit.
AS=$ST; rm -rf "$AS/state" "$AS/db"; : > "$AS/cli.log"; : > "$AS/out"; printf 'R 5000 83:c4:12:83:d7\nS aa:00:00:00:00:23 5 -60\nS aa:00:00:00:00:24 5 -82\nS aa:00:00:00:00:32 5 -60\nS aa:00:00:00:00:33 5 -70\n' > "$AS/run/peer-sta"
M1=aa:00:00:00:00; ASLAST=0
printf '%s\n%s\n' "$BTM" "$BCN" > "$AS/sta/$M1:11"; cp "$AS/sta/$M1:11" "$AS/sta/$M1:12"; cp "$AS/sta/$M1:11" "$AS/sta/$M1:13"; cp "$AS/sta/$M1:11" "$AS/sta/$M1:14"; cp "$AS/sta/$M1:11" "$AS/sta/$M1:1c"; cp "$AS/sta/$M1:11" "$AS/sta/$M1:1d"; cp "$AS/sta/$M1:11" "$AS/sta/$M1:20"; cp "$AS/sta/$M1:11" "$AS/sta/$M1:21"; cp "$AS/sta/$M1:11" "$AS/sta/$M1:22"; cp "$AS/sta/$M1:11" "$AS/sta/$M1:30"; cp "$AS/sta/$M1:11" "$AS/sta/$M1:31"; for k in 32 33 34; do echo "$BTM" > "$AS/sta/$M1:$k"; done
echo "$BTM" > "$AS/sta/$M1:15"; echo "$BTM" > "$AS/sta/$M1:23"; echo "$BTM" > "$AS/sta/$M1:24"; echo "$BTM" > "$AS/sta/$M1:1e"; echo "$BTM" > "$AS/sta/$M1:16"; echo "$BTM" > "$AS/sta/$M1:1a"; echo "$BTM" > "$AS/sta/$M1:1b"
echo "$BCN" > "$AS/sta/$M1:17"; cp "$AS/sta/$M1:17" "$AS/sta/$M1:18"; cp "$AS/sta/$M1:17" "$AS/sta/$M1:19"
walk() { # N: the walk away: strong, then falling past -70 at 5015, poor and worse
  case $1 in [0-9]*) n=$1;; esac
  if [ "$n" -lt 5010 ]; then echo -55; elif [ "$n" -lt 5015 ]; then echo -$((55 + (n - 5005) * 3)); elif [ "$n" -lt 5030 ]; then echo -$((71 + (n - 5015) / 3)); else echo -78; fi; }
asr() { # NOW [board extras]
  printf '. %s\nAP_STEER=1 AP_STEER_AFTER=99999 AP_STEER_EXEMPT=aa:00:00:00:00:1a %s\n' "$O/etc/patronus/board.sh" "${2:-}" > "$AS/board.sh"
  for mode in once active; do
    if [ $mode = once ]; then [ $(( $1 - ASLAST )) -ge 30 ] || continue; ASLAST=$1; fi
    AP_BOARD=$AS/board.sh AP_RENDER_OUT=$AS/run AP_STEER_STATE=$AS/state AP_STEER_DB=$AS/db AP_STEER_NOW=$1 AP_STEER_CLOCK=14:00 \
      AP_STEER_DUMP_DIR=$AS/dump AP_STEER_FDB_FILE=$AS/fdb AP_STEER_WIRED="1 2 3 4 5" AP_CLI=$AS/cli sh "$O/usr/libexec/patronus/ap-steer" $mode >> "$AS/out" 2>&1; done
  rm -f "$AS/dump"/*; }
fdbhead
actrace() { # FROM TO [extras]: the whole scene
  for n in $(seq $1 5 $2); do
    w=$(walk $n)
    [ "$n" -lt 5040 ] && stsay wl5-m $M1:20 $w $((n * 100000)) 700
    stsay wl5-m $M1:21 $w $((n * 100000)) 700
    # 30: a Wi-Fi call (50 packets/s of 160 bytes each way = 64 kbit/s each way, under AP_STEER_IDLE) until 5100, then idle; 31: a bulk transfer, same signal
    k=$(( (n - 5000) / 5 )); if [ "$n" -lt 5100 ]; then stsay wl5-m $M1:30 -80 $((1000000000 + k * 80000)) 700 $((k * 250)) $((k * 250)); else stsay wl5-m $M1:30 -80 $((1000000000 + 20 * 80000)) 700 5000 5000; fi
    stsay wl5-m $M1:31 -80 $((n * 100000 + k * 5000000)) 700 $((k * 500)) $((k * 20))
    for q in 32 33 34; do stsay wl5-m $M1:$q -76 $((1000000000 + k * 80000)) 700 $((k * 250)) $((k * 250)); done   # calls at -76 dBm: 32 peer says -60, 33 peer says -70, 34 unknown to the peer
    if [ "$n" -lt 5035 ] || [ "$n" -ge 5110 ]; then stsay wl5-m $M1:22 -80 $((n * 100000)) 700; else stsay wl5-m $M1:22 -55 $((n * 100000)) 700; fi   # poor, fine, poor again
    if [ "$n" -lt 5040 ]; then stsay wl5-m $M1:11 $w $((n * 100000)) 700; elif [ "$n" -ge 5100 ] && [ "$n" -lt 5200 ]; then stsay wl5-m $M1:11 -75 $((n * 100000)) $((n - 5090)); fi
    stsay wl5-m $M1:12 $w $((n * 100000)) 700; stsay wl5-m $M1:13 $w $((n * 100000)) 700; stsay wl5-m $M1:14 $w $((n * 100000)) 700
    if [ "$n" -lt 5010 ]; then stsay wl24-m $M1:15 -50 $((n * 100000)) 700; elif [ "$n" -lt 5030 ]; then stsay wl24-m $M1:15 -$((50 + (n - 5005) * 2)) $((n * 100000)) 700; else stsay wl24-m $M1:15 -79 $((n * 100000)) 700; fi
    for k in 23 24 25; do if [ "$n" -lt 5010 ]; then stsay wl24-m $M1:$k -50 $((n * 100000)) 700; elif [ "$n" -lt 5030 ]; then stsay wl24-m $M1:$k -$((50 + (n - 5005) * 2)) $((n * 100000)) 700; else stsay wl24-m $M1:$k -79 $((n * 100000)) 700; fi; done
    stsay wl5-m $M1:16 -76 5000 700; stsay wl5-m $M1:1a -80 $((n * 100000)) 700; stsay wl5-m $M1:1b -55 $((n * 100000)) 700
    for k in 17 18 19; do stsay wl5-m $M1:$k -82 $((n * 100000)) 700; done
    if [ $(( (n - 5000) / 20 % 2 )) = 0 ]; then stsay wl5-m $M1:1e -80 $((n * 100000)) 700; else stsay wl5-m $M1:1e -62 $((n * 100000)) 700; fi   # hovers around the threshold
    [ "$n" -ge 5100 ] && { stsay wl5-m $M1:1c -75 $((n * 100000)) 700; stsay wl5-m $M1:1d -82 $((n * 100000)) 700; }
    asr $n "${3:-}"; done; }
rep() { # TIME MAC OTHER_DBM OWN_DBM: the beacon report a station sends
  { echo "$1 wl5-m BEACON-RESP-RX $2 1 00 $(evh 94:00:00:00:00:01 $4)"; echo "$1 wl5-m BEACON-RESP-RX $2 1 00 $(evh 06:aa:bb:cc:11:11 $3)"; } >> "$AS/state/events"; }
actrace 5000 5020 "AP_STEER_DRYRUN=0"
mkdir -p "$AS/state"
for k in 11 12 13; do rep 5022 $M1:$k -52 -76; done; rep 5022 $M1:14 -72 -76; rep 5022 $M1:30 -52 -80; rep 5022 $M1:31 -52 -80; rep 5022 $M1:20 -52 -76; rep 5022 $M1:22 -52 -80; echo "5022 wl5-m BEACON-RESP-RX $M1:21 1 00 $(evh 06:aa:bb:cc:11:11 -52)" >> "$AS/state/events"; rep 5022 $M1:17 -60 -82; rep 5022 $M1:18 -70 -82; rep 5022 $M1:19 -80 -82
actrace 5025 5025
echo "5027 wl5-m BEACON-RESP-RX $M1:21 1 00 $(evh 94:00:00:00:00:01 -55)" >> "$AS/state/events"
actrace 5030 5030
echo "5033 wl5-m BSS-TM-RESP $M1:11 dialog_token=1 status_code=0 bss_termination_delay=0 target_bssid=06:aa:bb:cc:11:11" >> "$AS/state/events"
echo "5033 wl5-m BSS-TM-RESP $M1:13 dialog_token=1 status_code=7 bss_termination_delay=0" >> "$AS/state/events"
echo "5033 wl5-m BSS-TM-RESP $M1:20 dialog_token=1 status_code=0 bss_termination_delay=0 target_bssid=06:aa:bb:cc:11:11" >> "$AS/state/events"
actrace 5035 5045
# the station is on the other unit now; its signal there (the other unit's message, ap-coord peerlink)
printf 'R 5046 83:c4:12:83:d7\nS %s:11 5 -52\nS %s:20 5 -90\n' "$M1" "$M1" > "$AS/run/peer-sta"
actrace 5050 5095
{ printf 'R 5100 83:c4:12:83:d7\nM %s:1c 5090 -77 0\nM %s:1d 5090 -77 0\n' "$M1" "$M1"; } > "$AS/run/peer-sta"
actrace 5100 5105; rep 5107 $M1:1d -58 -82; rep 5107 $M1:30 -52 -80; actrace 5110 5112; rep 5113 $M1:22 -52 -80; actrace 5115 5310
al() { awk -v m="$1" -v c="$2" '$3 == c && ($4 == m || $5 == m)' "$AS/cli.log"; }   # lines: TIME IF CMD MAC ARGS (deny_acl: TIME IF deny_acl ADD_MAC MAC)
t11=$(al $M1:11 bss_tm_req | head -1 | cut -d' ' -f1)
[ "$t11" = 5025 ] && al $M1:11 bss_tm_req | head -1 | grep 'valid_int=255 neighbor=06:aa:bb:cc:11:11,0x0000008f,[0-9]*,36,9,0301ff' >/dev/null && ! al $M1:11 bss_tm_req | head -1 | grep disassoc >/dev/null \
  && ok "active steering: Ron's walk (a request 15 s after the signal reached -70 dBm, naming the better unit first, no disconnect)" || { no "active steering: first request of 11 at [$t11]"; al $M1:11 bss_tm_req; tail -5 "$AS/db/decisions"; }
al $M1:11 req_beacon | head -1 | grep . >/dev/null && [ "$(al $M1:11 req_beacon | head -1 | cut -d' ' -f1)" -le 5020 ] \
  && ok "active steering: the station is asked what it hears as soon as it turns poor (the answer is there when the time is up)" || { no "active steering: no early beacon request"; al $M1:11 req_beacon; }
[ "$(al $M1:11 bss_tm_req | wc -l)" = 1 ] && ! al $M1:11 deny_acl | grep . >/dev/null \
  && ok "active steering: a station that accepts is asked once, never disconnected, and the departure is recorded" || { no "active steering: 11 asked $(al $M1:11 bss_tm_req | wc -l) times"; al $M1:11 bss_tm_req deny_acl; }
grep -q '"mac":"aa:00:00:00:00:11".*"action":"departed"' "$AS/db/decisions" && grep -q '"mac":"aa:00:00:00:00:11".*"action":"landed".*now on the other unit.s 5 GHz at -52 dBm there (was -74 dBm here' "$AS/db/decisions" \
  && ok "active steering: decision records show the move: left this unit at -78 dBm, landed on the other unit at -52 dBm" || { no "active steering: departed/landed missing"; grep ':11"' "$AS/db/decisions" | tail -6; }
grep -q '"action":"btm-answer".*accepted' "$AS/db/decisions" && ok "active steering: the answer to the request is in the records" || no "active steering: no btm-answer record"
i12=$(al $M1:12 bss_tm_req | grep -c disassoc_imminent=1); t12=$(al $M1:12 bss_tm_req | grep disassoc_imminent=1 | head -1 | cut -d' ' -f1)
[ "$i12" = 1 ] && [ "$t12" = 5050 ] && al $M1:12 bss_tm_req | grep disassoc_imminent=1 | grep 'disassoc_timer=100 .*neighbor=06:aa:bb:cc:11:11' >/dev/null \
  && ok "active steering: a station that ignored the request and is still poor 25 s later is asked again, once, with disassociation in 10 s" || { no "active steering: escalation of 12 ($i12 at $t12)"; al $M1:12 bss_tm_req; }
a12=$(awk -v m=$M1:12 '$3 == "deny_acl" && $5 == m { print $1, $4 }' "$AS/cli.log" | tr '\n' ' ')
case "$a12" in *"5060 ADD_MAC"*"5080 DEL_MAC"*) ok "active steering: the forced one is refused here for 20 s only after its timer, then released ($a12)";; *) no "active steering: block of 12: $a12"; grep 'deny_acl' "$AS/cli.log" | head;; esac
{ al $M1:13 deny_acl; al $M1:13 bss_tm_req | grep disassoc; } | grep . >/dev/null && no "active steering: forced a station that answered 'no suitable candidate': $(grep $M1:13 "$AS/cli.log")" \
  || ok "active steering: a station that declines with 'no suitable candidate' is never forced"
al $M1:14 bss_tm_req | grep . >/dev/null && no "active steering: moved a station although the other unit is only 4 dB better" \
  || { grep -q '"mac":"aa:00:00:00:00:14".*other unit not clearly better' "$AS/db/decisions" && grep -q '"mac":"aa:00:00:00:00:14".*nowhere better' "$AS/db/decisions" && ok "active steering: the other unit not clearly better (4 dB < 10) -> staying, with the reason recorded" || no "active steering: no 'not clearly better' record"; }
t15=$(al $M1:15 bss_tm_req | cut -d' ' -f1 | tr '\n' ' ')
case "$t15" in "5035 5080 5170 "*) ok "active steering: a moving station without 802.11k is asked to measure (soft), retried after 45 s, doubling per decline ($t15)";; *) no "active steering: soft requests for 15 at [$t15]"; grep ':15"' "$AS/db/decisions" | tail -4;; esac
al $M1:15 bss_tm_req | head -1 | grep 'neighbor=06:aa:bb:cc:11:12,.*,1,7,0301ff\|neighbor=06:aa:bb:cc:11:12,.*,7,0301ff' >/dev/null && ok "active steering: the soft request lists every other unit's BSS of the SSID" || { no "active steering: soft request candidates"; al $M1:15 bss_tm_req | head -2; }
grep -q "$M1:16\|$M1:1a\|$M1:1b" "$AS/cli.log" && no "active steering: touched an idle, exempt or strong station: $(grep "$M1:16\|$M1:1a\|$M1:1b" "$AS/cli.log" | head -2)" || ok "active steering: a poor but idle and still station, an exempt-listed one and a strong one are left alone"
al $M1:17 deny_acl | grep . >/dev/null && [ "$(awk -v m=$M1:17 '$3 == "deny_acl" && $4 == "ADD_MAC" && $5 == m { print $1 }' "$AS/cli.log" | sort -u | wc -l)" = 1 ] \
  && ok "active steering: no 802.11v, below -78 dBm and its report shows the other unit 22 dB better: ONE disconnect (refused here 20 s), not repeated within 5 min" || { no "active steering: legacy 17"; grep $M1:17 "$AS/cli.log" | head; }
grep "$M1:18\|$M1:19" "$AS/cli.log" | grep -v req_beacon >/dev/null && no "active steering: disconnected a legacy station without proof (12 dB / other unit too weak): $(grep "$M1:18\|$M1:19" "$AS/cli.log")" \
  || ok "active steering: a station without 802.11v is not disconnected when the other unit is not 15 dB better or hears it below -75 dBm (never into nothing)"
grep -q '"mac":"aa:00:00:00:00:11".*"action":"returned".*time 1 in a row): not steered again for 600 s' "$AS/db/decisions" && [ "$(al $M1:11 bss_tm_req | wc -l)" = 1 ] \
  && ok "active steering: a station that comes back after it was moved is held 600 s (no ping-pong), not asked again although poor" || { no "active steering: returned hold"; grep ':11"' "$AS/db/decisions" | grep returned; al $M1:11 bss_tm_req; }
grep -q "$M1:1c" "$AS/cli.log" && no "active steering: steered a station the other unit had just sent here: $(grep $M1:1c "$AS/cli.log" | head -2)" \
  || ok "active steering: a station the other unit just sent here is held (600 s), not sent back"
[ "$(al $M1:1e bss_tm_req | wc -l)" -le 4 ] && [ "$(al $M1:1e bss_tm_req | wc -l)" -ge 1 ] && ok "active steering: a station hovering around the threshold keeps its back-off across short recoveries ($(al $M1:1e bss_tm_req | wc -l) requests in 310 s, not one per dip)" || no "active steering: flapping station asked $(al $M1:1e bss_tm_req | wc -l) times"
al $M1:1d bss_tm_req | head -1 | grep . >/dev/null && ok "active steering: the hold never keeps a station below -78 dBm where it is (walking back the way it came is not ping-pong)" || no "active steering: held station at -82 dBm was not steered"
grep '"mac":"aa:00:00:00:00:20".*"action":"landed-worse".*landed 16 dB weaker than it was here (time 1): not moved again for 3600 s' "$AS/db/decisions" >/dev/null \
  && ok "active steering: a station that landed on the other unit 16 dB weaker is held here 1 h (doubling to 6 h), so a bad move is not repeated every few minutes" || { no "active steering: landed-worse"; grep ':20"' "$AS/db/decisions" | tail -3; }
al $M1:21 req_beacon | grep ' 7324' >/dev/null && ! al $M1:21 bss_tm_req | grep . >/dev/null && grep '"mac":"aa:00:00:00:00:21".*other unit not clearly better (it hears 06:aa:bb:cc:11:11 at -52 dBm, -55 dBm here: 3 dB' "$AS/db/decisions" >/dev/null \
  && ok "active steering: a report that names only the other unit is completed by asking what the station hears of this unit (its own reading of both): 3 dB better, not 24" || { no "active steering: own-channel report"; al $M1:21 req_beacon; grep ':21"' "$AS/db/decisions" | tail -3; }
l22=$(al $M1:22 bss_tm_req | awk '$1 >= 5110' | head -1)
case "$l22" in "") no "active steering: no request in the second poor spell of 22";; *disassoc*) no "active steering: forced at the start of a new poor spell (stale request of the last one): $l22";;
  *) ok "active steering: a new poor spell starts with a plain request, never with a forced one built on the last spell's request";; esac
al $M1:23 bss_tm_req | grep . >/dev/null && ! al $M1:24 bss_tm_req | grep . >/dev/null && ! al $M1:25 bss_tm_req | grep . >/dev/null \
  && ok "active steering: a blind request needs knowledge of the other unit: last heard there 20 dB better -> asked; last heard there 3 dB worse, or never heard there and not below -78 dBm -> not asked" || { no "active steering: blind requests 23=$(al $M1:23 bss_tm_req | wc -l) 24=$(al $M1:24 bss_tm_req | wc -l) 25=$(al $M1:25 bss_tm_req | wc -l)"; grep ':2[345]"' "$AS/db/decisions" | tail -3; }
c30=$(al $M1:30 bss_tm_req | awk '$1 < 5100' | wc -l); m30=$(al $M1:30 req_beacon | awk '$1 < 5100' | wc -l); d30=$(al $M1:30 deny_acl | awk '$1 < 5100' | wc -l); i30=$(al $M1:30 bss_tm_req | awk '$1 < 5100' | grep -c disassoc)
c31=$(al $M1:31 bss_tm_req | awk '$1 < 5100' | wc -l); f30=$(al $M1:30 bss_tm_req | head -1 | cut -d' ' -f1)
[ "$c30" -ge 1 ] && [ "$c30" -le 4 ] && [ "$m30" = 0 ] && [ "$d30" = 0 ] && [ "$i30" = 0 ] && [ "$f30" -le 5020 ] && grep '"mac":"aa:00:00:00:00:30".*IN A CALL.*plain move request' "$AS/db/decisions" >/dev/null \
  && ok "active steering: a call (64 kbit/s each way, under AP_STEER_IDLE) that is poor with a better unit known gets a PLAIN move request within seconds (first at $f30), never a beacon request, 'disassociation imminent' or disconnect; retries back off ($c30 in 100 s)" || { no "active steering: call 30: bss_tm=$c30 (first $f30) beacon=$m30 deny=$d30 imminent=$i30"; grep ':30"' "$AS/db/decisions" | tail -3; }
[ "$c31" -ge 1 ] && ok "active steering: the same station with bulk traffic is steered by the normal rules" || no "active steering: bulk station 31 not steered"
al $M1:32 bss_tm_req | grep neighbor >/dev/null && ! al $M1:32 req_beacon | grep . >/dev/null && ! al $M1:33 bss_tm_req | grep . >/dev/null && ! al $M1:34 bss_tm_req | grep . >/dev/null \
  && ok "active steering: in a call the move request needs a unit known 8 dB better (the other unit's own last reading of the station): 16 dB better -> asked, 6 dB better or unknown above -78 dBm -> not asked" || { no "active steering: call peer knowledge: 32=$(al $M1:32 bss_tm_req | wc -l) 33=$(al $M1:33 bss_tm_req | wc -l) 34=$(al $M1:34 bss_tm_req | wc -l)"; grep ':3[234]"' "$AS/db/decisions" | tail -3; }
bad=$(grep '^ap-steer:' "$AS/out" | head -1); [ -z "$bad" ] && grep -q '^1970-01-01 [0-9:]* ap-steer: aa:00:00:00:00:11 btm' "$AS/out" && ok "ap-steer: every log line starts with its date and time" || { no "ap-steer: untimestamped log line: $bad"; tail -3 "$AS/out"; }
python3 - "$AS/db/decisions" <<'PY' && ok "active steering: the decision records are valid JSON with signal, evidence, other unit's signal, action and reason" || no "active steering: decisions file is not valid JSON"
import json,sys
n=0
for l in open(sys.argv[1]):
    d=json.loads(l); n+=1
    for k in ("t","mac","bss","signal","evidence","other_dbm","better_db","action","why"): assert k in d,k
assert n>10,n
PY
# observe mode: the same trace records what it would do and sends nothing
rm -rf "$AS/state" "$AS/db"; : > "$AS/cli.log"; ASLAST=0; fdbhead
actrace 5000 5020 "AP_STEER_DRYRUN=1"; mkdir -p "$AS/state"; rep 5022 $M1:11 -52 -76; actrace 5025 5040 "AP_STEER_DRYRUN=1"
! grep -q 'bss_tm_req\|deny_acl' "$AS/cli.log" && grep -q '"mac":"aa:00:00:00:00:11".*"action":"btm"' "$AS/db/decisions" \
  && ok "active steering: AP_STEER_DRYRUN=on records the decision (btm) and sends no request, no disconnect" || { no "active steering: dry run"; cat "$AS/cli.log"; }
head -1 "$AS/state/share" | grep '^PL1 ' >/dev/null && grep "^S $M1:12 5 " "$AS/state/share" >/dev/null && ok "ap-steer: a unit that never moved anyone still shares its station list with the other unit (peer_out)" || { no "ap-steer: no share file on a unit that moved nobody"; ls "$AS/state" | head -20; }
rm -rf "$AS/state" "$AS/db"; : > "$AS/cli.log"; ASLAST=0; fdbhead
actrace 5000 5040 "AP_STEER_ACTIVE=off"; ! grep -q 'bss_tm_req\|req_beacon' "$AS/cli.log" && ok "active steering: AP_STEER_ACTIVE=off turns it off" || no "active steering: still active when off"
# a station without 802.11v whose poor spell is first noticed late (a slow pass: no pass fell between 3 s and AP_STEER_ACTIVE_AFTER s
# of it, or the one early request got lost) is asked what it hears when the time is up, and is then disconnected once. It used to say
# "no proof ... left alone" forever: the only beacon request of a legacy station was the one inside that window (hwsim run 63427)
rm -rf "$AS/state" "$AS/db"; : > "$AS/cli.log"; ASLAST=0; fdbhead; printf 'R 7000 83:c4:12:83:d7\n' > "$AS/run/peer-sta"; echo "$BCN" > "$AS/sta/$M1:40"
for n in 7000 7020; do stsay wl5-m $M1:40 -82 $((n * 100000)) 700; asr $n "AP_STEER_ACTIVE_AFTER=15"; done
mkdir -p "$AS/state"; al $M1:40 req_beacon | grep . >/dev/null && rep 7022 $M1:40 -60 -82   # the station answers only if it was asked
for n in 7025 7030 7035; do stsay wl5-m $M1:40 -82 $((n * 100000)) 700; asr $n "AP_STEER_ACTIVE_AFTER=15"; done
[ "$(al $M1:40 req_beacon | head -1 | cut -d' ' -f1)" = 7020 ] && [ "$(al $M1:40 req_beacon | wc -l)" = 1 ] \
  && ok "active steering: a station without 802.11v that was first seen poor after the early window is asked what it hears (once) when AP_STEER_ACTIVE_AFTER is over" \
  || { no "active steering: late legacy station: beacon requests [$(al $M1:40 req_beacon | cut -d' ' -f1 | tr '\n' ' ')]"; tail -4 "$AS/db/decisions"; }
[ "$(awk -v m=$M1:40 '$3 == "deny_acl" && $4 == "ADD_MAC" && $5 == m { print $1 }' "$AS/cli.log" | sort -u | tr '\n' ' ')" = "7025 " ] && ! al $M1:40 bss_tm_req | grep . >/dev/null \
  && ok "active steering: ... and with its report (22 dB better elsewhere) it gets the one disconnect, no move request" \
  || { no "active steering: late legacy station not disconnected once: $(grep $M1:40 "$AS/cli.log" | cut -c1-80 | tr '\n' '|')"; tail -4 "$AS/db/decisions"; }
# ap-coord peerlink: strict parsing of the other unit's message, where the other unit is
PL=$W/pl; rm -rf "$PL"; mkdir -p "$PL/run" "$PL/bin"; printf 'interface=wl5-m\nbssid=94:83:c4:18:83:fc\n' > "$PL/run/ap5.conf"; echo "94:83:c4:12:83:d7 5180 -60 none 80 42 Home_Net" > "$PL/run/peers-5"
printf '. %s\n' "$O/etc/patronus/board.sh" > "$PL/board.sh"
plx() { env AP_BOARD=$PL/board.sh AP_RENDER_OUT=$PL/run AP_COORD_EPOCH=7000 "$@"; }
printf 'PL1 83:c4:12:83:d7 6999\nS aa:bb:cc:dd:ee:01 5 -61\nS aa:bb:cc:dd:ee:02 24 -70\nS ; rm -rf / 5 -50\nS aa:bb:cc:dd:ee:03 7 -50\nM aa:bb:cc:dd:ee:04 6990 -77 1\nM aa:bb:cc:dd:ee:05 x -77 1\nX anything\n' \
  | plx sh "$O/usr/libexec/patronus/ap-coord" peerlink recv
[ "$(cat "$PL/run/peer-sta")" = "R 7000 83:c4:12:83:d7
S aa:bb:cc:dd:ee:01 5 -61
S aa:bb:cc:dd:ee:02 24 -70
M aa:bb:cc:dd:ee:04 6990 -77 1" ] && ok "ap-coord peerlink: the other unit's message is parsed strictly (bad MACs, bands, numbers, unknown lines dropped)" || { no "ap-coord peerlink recv"; cat "$PL/run/peer-sta"; }
printf 'PL1 83:c4:18:83:fc 6999\nS aa:bb:cc:dd:ee:01 5 -61\n' | plx sh "$O/usr/libexec/patronus/ap-coord" peerlink recv; [ "$(head -1 "$PL/run/peer-sta" | cut -d' ' -f3)" = 83:c4:12:83:d7 ] \
  && ok "ap-coord peerlink: a message from this unit itself (or garbage) never replaces the other unit's" || no "ap-coord peerlink accepted its own message"
printf 'garbage\n' | plx sh "$O/usr/libexec/patronus/ap-coord" peerlink recv; head -1 "$PL/run/peer-sta" | grep '^R 7000 ' >/dev/null && ok "ap-coord peerlink: garbage keeps the last good message" || no "ap-coord peerlink: garbage replaced the message"
printf '#!/bin/sh\nif [ "$1" = neigh ]; then echo "10.0.0.7 dev br-lan lladdr 94:83:c4:12:83:d5 STALE"; echo "10.0.0.9 dev br-lan lladdr 94:83:c4:18:83:fc REACHABLE"; echo "10.0.0.1 dev br-lan lladdr 02:00:00:00:00:01 REACHABLE"; fi\n' > "$PL/bin/ip"
printf '#!/bin/sh\ncat > %s/nc.in; echo "$@" > %s/nc.args\n' "$PL" "$PL" > "$PL/bin/nc"; chmod +x "$PL/bin/ip" "$PL/bin/nc"
[ "$(plx env PATH="$PL/bin:$PATH" sh "$O/usr/libexec/patronus/ap-coord" peerlink status | head -1)" = "peers: 10.0.0.7 " ] \
  && ok "ap-coord peerlink: the other unit is found from the neighbour table (LAN MAC shares octets 2-5 with its BSSID), not this unit" || no "ap-coord peerlink peer discovery: $(plx env PATH="$PL/bin:$PATH" sh "$O/usr/libexec/patronus/ap-coord" peerlink status)"
mkdir -p "$PL/run/steer"; echo "PL1 83:c4:18:83:fc 7000" > "$PL/run/steer/share"; plx env PATH="$PL/bin:$PATH" sh "$O/usr/libexec/patronus/ap-coord" peerlink push
[ "$(cat "$PL/nc.args")" = "-w 2 10.0.0.7 47281" ] && grep -q '^PL1 83:c4:18:83:fc' "$PL/nc.in" && ok "ap-coord peerlink: pushes the station list to the other unit (TCP 47281)" || { no "ap-coord peerlink push"; cat "$PL/nc.args"; }
printf '. %s\nAP_STEER_PEERS="192.168.9.2 192.168.9.3"\n' "$O/etc/patronus/board.sh" > "$PL/board2.sh"; plx env AP_BOARD=$PL/board2.sh PATH="$PL/bin:$PATH" sh "$O/usr/libexec/patronus/ap-coord" peerlink status | head -1 | grep 'peers: 192.168.9.2 192.168.9.3' >/dev/null && ok "ap-coord peerlink: AP_STEER_PEERS names the other units explicitly" || no "ap-coord peerlink AP_STEER_PEERS"
# hostapd's own minimum signal to join (rssi_reject_assoc_rssi), per radio, defaults conservative, validated
aprender rj "$TWO"
{ [ "$(seg rj rssi_reject_assoc_rssi)" = -85 ] && [ "$(sed -n 's/^rssi_reject_assoc_rssi=//p' "$A/rj/ap24.conf" | head -1)" = -90 ] && [ "$(grep -c '^rssi_reject_assoc_rssi=' "$A/rj/ap5.conf")" = 2 ] && [ "$(seg rj rssi_reject_assoc_timeout)" = 30 ]; } \
  && ok "ap: hostapd refuses to let a station join below -85 dBm (5 GHz) / -90 dBm (2.4 GHz) on every BSS, for 30 s per refusal (conservative defaults)" || { no "ap: rssi_reject defaults"; grep rssi "$A/rj/ap5.conf"; }
aprender rj2 "$TWO
AP_REJECT_RSSI5=0 AP_REJECT_RSSI24=-75 AP_REJECT_TIMEOUT=5"
{ ! grep -q rssi_reject "$A/rj2/ap5.conf" && [ "$(sed -n 's/^rssi_reject_assoc_rssi=//p' "$A/rj2/ap24.conf" | head -1)" = -75 ] && [ "$(sed -n 's/^rssi_reject_assoc_timeout=//p' "$A/rj2/ap24.conf" | head -1)" = 5 ]; } \
  && ok "ap: AP_REJECT_RSSI5=0 turns the minimum off for that radio; the timeout is a setting" || no "ap: rssi_reject settings"
aprender rj3 "$TWO
AP_REJECT_RSSI5=-20 AP_REJECT_RSSI24=x"
{ ! grep -q rssi_reject "$A/rj3/ap5.conf" "$A/rj3/ap24.conf"; } && grep -q 'AP_REJECT_RSSI5=-20 is outside -60..-100' "$A/rj3.out" && ok "ap: a minimum signal outside -60..-100 dBm (or not a number) is refused (off, with a message), so no setting can lock every station out" || { no "ap: rssi_reject validation"; cat "$A/rj3.out"; }
# `ap reject`: the join floor into the RUNNING hostapds (live, no restart; `ap-wifi apply` runs it after a change that
# needs no restart: before, a changed floor only took effect at the next radio restart, seen live 2026-12-08)
RJ=$A/rjlive; mkdir -p "$RJ/bin"; printf '#!/bin/sh\necho "$@" >> %s/cli.log\n' "$RJ" > "$RJ/bin/hostapd_cli"; chmod +x "$RJ/bin/hostapd_cli"
printf '. %s\n%s\nAP_REJECT_RSSI5=-75 AP_REJECT_RSSI24=-30\n' "$O/etc/patronus/board.sh" "$TWO" > "$RJ/board.sh"; : > "$RJ/cli.log"
PATH="$RJ/bin:$PATH" AP_BOARD=$RJ/board.sh AP_RENDER_OUT=$A/rj2 sh "$O/usr/libexec/patronus/ap" reject > "$RJ/out" 2>&1
n5=$(grep -c ' -i wl5-[a-z]* set rssi_reject_assoc_rssi -75$' "$RJ/cli.log"); n24=$(grep -c ' -i wl24-[a-z]* set rssi_reject_assoc_rssi 0$' "$RJ/cli.log")
{ [ "$n5" = 2 ] && [ "$n24" -ge 1 ] && [ "$(grep -c 'set rssi_reject_assoc_timeout 30$' "$RJ/cli.log")" -ge 3 ] && ! grep -q 'rssi_reject_assoc_rssi -30' "$RJ/cli.log" \
  && grep -q 'AP_REJECT_RSSI24=-30 is outside' "$RJ/out" && grep -q 'reject wl5-m: joins below -75 dBm refused' "$RJ/out"; } \
  && ok "ap reject: sets the 5 GHz floor on every running 5 GHz BSS, an invalid 2.4 GHz value turns that floor off (never applied), no restart" \
  || { no "ap reject live: 5=$n5 24=$n24"; cat "$RJ/out" "$RJ/cli.log" | sed 's/^/    /'; }

# the old idle path (12.18a) must not touch a call either: a weak 'idle' 802.11v station with the act pass' mark of a live call
rm -rf "$ST/state" "$ST/db"; fdbhead; : > "$ST/cli.log"
echo "$BTM" > "$ST/sta/aa:00:00:00:00:41"; echo "$BTM" > "$ST/sta/aa:00:00:00:00:42"
for n in 9000 9100 9200 9300; do b=$((n * 10)); mkdir -p "$ST/state"; echo "0 0 $((n - 5)) 0 $((n - 5))" > "$ST/state/rtp-aa:00:00:00:00:41"
  stsay wl5-m aa:00:00:00:00:41 -80 "$b" 700; stsay wl5-m aa:00:00:00:00:42 -80 "$b" 700; stround $n 14:00 "$SB AP_STEER_BTM_EVERY=60"; done
grep 'aa:00:00:00:00:41' "$ST/cli.log" | grep -v set_neighbor >/dev/null && no "ap-steer: the idle path moved a station in a call: $(grep aa:00:00:00:00:41 "$ST/cli.log")" \
  || { grep 'aa:00:00:00:00:42' "$ST/cli.log" | grep -v set_neighbor >/dev/null && ok "ap-steer: a weak 'idle' station that is in a call (marked by the active pass) is left alone by the 12.18a path too; the same without the mark is asked" || no "ap-steer: control station 42 not asked"; }
# 3a. Wi-Fi firmware crash containment (wifi-guard) and the Patronus hostapd package (docs 12.6d)
G=$W/wg; WGS=$O/usr/libexec/patronus/wifi-guard; mkdir -p "$G/bin"
printf '#!/bin/sh\necho "ap $*" >> %s/calls\n' "$G" > "$G/bin/ap"
printf '#!/bin/sh\nshift 4; echo "state=$(cat %s/bss-state)"\n' "$G" > "$G/bin/cli"
printf '#!/bin/sh\necho "logger $*" >> %s/calls\n' "$G" > "$G/bin/logger"; chmod +x "$G/bin/"*
wgenv() { env WG_STATE="$G/st" WG_RUN="$G/run" WG_AP="$G/bin/ap" WG_CLI="$G/bin/cli" WG_CTRL="$G/ctrl" WG_UPTIME="$G/uptime" \
  WG_LOGGER="$G/bin/logger" WG_KMSG="$G/kmsg" RECOVER_WAIT=0 "$@"; }
wgreset() { rm -rf "$G/st" "$G/run" "$G/ctrl" "$G/calls"; mkdir -p "$G/st" "$G/ctrl"; : > "$G/calls"; echo "100.00 50.00" > "$G/uptime"; echo ENABLED > "$G/bss-state"; }
wgreset; echo 5 > "$G/st/boot"; printf '4 31\n5 29\n' > "$G/st/crashes"
wgenv sh "$WGS" boot >/dev/null 2>&1
[ "$(cat "$G/st/boot")" = 6 ] && wgenv sh "$WGS" safe && grep -q 'PATRONUS-AP-SAFE-MODE on' "$G/calls" \
  && ok "wifi-guard: a firmware crash in each of the last 2 boots (restart loop) -> safe mode before hostapd starts" \
  || { no "wifi-guard: restart loop not detected"; cat "$G/calls"; }
wgenv sh "$WGS" boot >/dev/null 2>&1
[ "$(cat "$G/st/boot")" = 6 ] && ok "wifi-guard: a second ap start in the same boot is not a new boot" || no "wifi-guard: boot counted twice ($(cat "$G/st/boot"))"
wgreset; echo 5 > "$G/st/boot"; printf '3 31\n5 29\n' > "$G/st/crashes"
wgenv sh "$WGS" boot >/dev/null 2>&1
wgenv sh "$WGS" safe && no "wifi-guard: safe mode after a crash in only one of the last 2 boots" || ok "wifi-guard: one crashed boot is not a loop (no safe mode)"
if command -v python3 >/dev/null 2>&1; then
  python3 -c "import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])" "$G/ctrl/wl24-m" 2>/dev/null
  # kmsg: one record from before the guard started (ignored), then CRASH_MAX crashes
  kmsg() { : > "$G/kmsg"; echo '3,10,20000000,-;remoteproc remoteproc0: crash detected in cd00000.remoteproc: type fatal error' >> "$G/kmsg"
    i=0; while [ $i -lt "$1" ]; do echo "3,$((20 + 2 * i)),$((100000001 + i)),-;remoteproc remoteproc0: crash detected in cd00000.remoteproc: type fatal error" >> "$G/kmsg"
      echo "6,$((21 + 2 * i)),$((100000002 + i)),-;remoteproc remoteproc0: remote processor cd00000.remoteproc is now up" >> "$G/kmsg"; i=$((i + 1)); done; }
  wgreset; echo 7 > "$G/st/boot"; mkdir -p "$G/ctrl"; python3 -c "import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])" "$G/ctrl/wl24-m"
  kmsg 1; wgenv timeout 20 sh "$WGS" run >/dev/null 2>&1
  [ "$(grep -c '^7 ' "$G/st/crashes")" = 1 ] && grep -q 'PATRONUS-WIFI-CRASH' "$G/calls" && grep -q 'PATRONUS-WIFI-RECOVERED every BSS' "$G/calls" \
    && ! grep -q '^ap ' "$G/calls" && ! wgenv sh "$WGS" safe \
    && ok "wifi-guard: one crash is recorded (old kernel records ignored), BSSes back -> no restart, no safe mode" \
    || { no "wifi-guard: single crash handling"; cat "$G/calls" "$G/st/crashes"; }
  wgreset; echo 7 > "$G/st/boot"; python3 -c "import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])" "$G/ctrl/wl24-m"; echo DISABLED > "$G/bss-state"
  kmsg 1; wgenv timeout 20 sh "$WGS" run >/dev/null 2>&1
  grep -q 'ap stop' "$G/calls" && grep -q 'ap start' "$G/calls" && grep -q 'RECOVERED by restarting' "$G/calls" \
    && ok "wifi-guard: a BSS that did not come back after the crash -> the APs are restarted (no driver unload)" \
    || { no "wifi-guard: dead BSS not restarted"; cat "$G/calls"; }
  wgreset; echo 7 > "$G/st/boot"; python3 -c "import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])" "$G/ctrl/wl24-m"
  kmsg 3; wgenv CRASH_MAX=3 timeout 20 sh "$WGS" run >/dev/null 2>&1
  wgenv sh "$WGS" safe && grep -q 'PATRONUS-AP-SAFE-MODE on' "$G/calls" && grep -q 'ap start' "$G/calls" \
    && ok "wifi-guard: 3 crashes within 10 min -> safe mode + APs restarted with it" || { no "wifi-guard: crash burst not contained"; cat "$G/calls"; }
  grep -q 'rmmod\|modprobe -r' "$WGS" && no "wifi-guard: unloads a driver (crashes this board)" || ok "wifi-guard: never unloads ath11k"
else sk "wifi-guard run cases (no python3 to create the control sockets)"; fi
printf '#!/bin/sh\nexit 0\n' > "$G/safe-on"; printf '#!/bin/sh\nexit 1\n' > "$G/safe-off"; chmod +x "$G/safe-on" "$G/safe-off"
printf '. %s\n%s\n' "$O/etc/patronus/board.sh" "$TWO" > "$A/board-safe.sh"
for m in on off; do rm -rf "$A/safe-$m"; AP_GUARD=$G/safe-$m AP_BOARD=$A/board-safe.sh AP_RENDER_OUT=$A/safe-$m AP_SYSFS=$A/sys AP_PHY5=phy0 AP_PHY24=phy1 \
  sh "$O/usr/libexec/patronus/ap" render > "$A/safe-$m.out" 2>&1; done
[ "$(grep -c '^ssid=' "$A/safe-on/ap24.conf")" = 1 ] && grep -qx 'ssid=Example' "$A/safe-on/ap24.conf" && [ "$(grep -c '^ssid=' "$A/safe-on/ap5.conf")" = 1 ] \
  && [ "$(grep -c '^ssid=' "$A/safe-off/ap24.conf")" = 2 ] \
  && ok "ap: safe mode renders only the first SSID on each radio; normal mode both" || { no "ap: safe-mode render"; grep -h '^ssid=' "$A"/safe-*/ap*.conf; cat "$A/safe-on.out"; }
grep -q 'wifi-guard' "$O/usr/libexec/patronus/ap" && grep -q '"$WG" boot' "$O/usr/libexec/patronus/ap" && [ -x "$WGS" ] \
  && ok "ap: start counts the boot and keeps wifi-guard running (executable)" || no "ap: wifi-guard not wired into start"
HP=$D/hostapd; bad=
for f in hostapd.initd hostapd.confd patronus-xbss.diff; do
  want=$(awk -v f="$f" '$2 == f { print $1 }' "$HP/APKBUILD"); have=$(sha512sum "$HP/$f" | cut -d' ' -f1)
  [ -n "$want" ] && [ "$want" = "$have" ] || bad="$bad $f"; done
[ -z "$bad" ] && ok "hostapd/APKBUILD: sha512sums pin the local sources" || no "hostapd/APKBUILD: sha512sums out of date for:$bad"
grep -q 'ap_sta_drop_in_other_bss(hapd, sta->addr);' "$HP/patronus-xbss.diff" && grep -q 'hostapd_drv_sta_remove(bss, addr);' "$HP/patronus-xbss.diff" \
  && ok "hostapd patch: other-BSS removal goes to the driver synchronously before the new peer is added" || no "hostapd patch: synchronous removal missing"

# 3c. router-tier device settings (docs/router-tier-ui.md): guest networks, block lists, transmit power, LEDs,
#     scheduled restart, address trial. The real scripts against fakes (sysfs, nft, iw, hostapd_cli, rc-*, systemctl).
aprender gst "AP_SSIDS=\"m g\"
SSID_m=Main KEY_m=mainpass1 SSID_g=Guest KEY_g=guestpass1 GUEST_g=1 DENY_g='aa:bb:cc:dd:ee:01 junk'
AP_DENY='AA:BB:CC:DD:EE:02'"
g5=$(awk '/^bss=wl5-g$/,0' "$A/gst/ap5.conf" 2>/dev/null)
case "$g5" in *ap_isolate=1*"deny_mac_file=$A/gst/deny-wl5-g"*) ok "ap: a guest network always isolates its clients and has a deny file";;
  *) no "ap: guest BSS without ap_isolate/deny_mac_file"; cat "$A/gst.out"; sed 's/^/    /' "$A/gst/ap5.conf" 2>/dev/null;; esac
grep -q '^ap_isolate=0' "$A/gst/ap5.conf" && grep -q "^deny_mac_file=$A/gst/deny-wl5-m" "$A/gst/ap5.conf" \
  && ok "ap: a normal network is not isolated, every BSS gets its deny file" || no "ap: normal BSS rendering changed"
[ "$(cat "$A/gst/deny-wl24-g" 2>/dev/null | tr '\n' ' ')" = "aa:bb:cc:dd:ee:01 aa:bb:cc:dd:ee:02 " ] && [ "$(cat "$A/gst/deny-wl24-m" 2>/dev/null)" = "aa:bb:cc:dd:ee:02" ] \
  && [ "$(stat -c %a "$A/gst/deny-wl24-g" 2>/dev/null)" = 600 ] \
  && ok "ap: deny files = unit list + the network's own, lower case, junk dropped, 0600" || no "ap: deny files wrong: $(cat "$A"/gst/deny-* 2>/dev/null | tr '\n' ' ')"
# live: `ap txpower` / `ap acl` act on the running radios through iw / hostapd_cli (fakes record the calls)
FB=$A/fakebin; mkdir -p "$FB"
printf '#!/bin/sh\necho "iw $*" >> %s/calls\n' "$A" > "$FB/iw"; printf '#!/bin/sh\necho "hostapd_cli $*" >> %s/calls\n' "$A" > "$FB/hostapd_cli"; chmod +x "$FB"/*
printf '. %s\nAP_SSIDS="m g"\nSSID_m=Main KEY_m=mainpass1 SSID_g=Guest KEY_g=guestpass1 GUEST_g=1\nAP_TXPOWER5=17 AP_DENY=aa:bb:cc:dd:ee:03\n' "$O/etc/patronus/board.sh" > "$A/board-live.sh"
: > "$A/calls"; PATH=$FB:$PATH AP_BOARD=$A/board-live.sh AP_RENDER_OUT=$A/gst sh "$O/usr/libexec/patronus/ap" txpower > /dev/null 2>&1
PATH=$FB:$PATH AP_BOARD=$A/board-live.sh AP_RENDER_OUT=$A/gst sh "$O/usr/libexec/patronus/ap" acl > /dev/null 2>&1
c=$(cat "$A/calls")
case "$c" in *"iw dev wl5-m set txpower fixed 1700"*"iw dev wl24-m set txpower auto"*) ok "ap txpower: 5 GHz fixed 17 dBm, 2.4 GHz auto, no restart";; *) no "ap txpower: $c";; esac
case "$c" in *"-i wl5-g deny_acl CLEAR"*"-i wl5-g deny_acl ADD_MAC aa:bb:cc:dd:ee:03"*) ok "ap acl: deny lists pushed to the running hostapds (DENY_ACL)";; *) no "ap acl: $c";; esac
# live: `ap airtime` (docs 12.20) writes mac80211's airtime queue limit + fairness for each radio whose driver has AQL,
# and leaves a driver without it alone
DB=$A/dbg; mkdir -p "$DB/phy0" "$DB/phy1"; for p in phy0 phy1; do : > "$DB/$p/aql_enable"; : > "$DB/$p/aql_txq_limit"; : > "$DB/$p/airtime_flags"; done
FA=$A/fakeaql; mkdir -p "$FA"
printf '#!/bin/sh\ncase "$*" in "phy phy0 info"|"phy phy1 info") echo "		* [ AQL ]: Airtime-based queue limits";; esac\n' > "$FA/iw"; chmod +x "$FA/iw"
printf '. %s\nAP_SSIDS=m\nAP_AQL_LOW24=1500 AP_AQL_HIGH24=4000 AP_ATF=off\n' "$O/etc/patronus/board.sh" > "$A/board-air.sh"
ao=$(PATH=$FA:$PATH AP_BOARD=$A/board-air.sh AP_DEBUGFS=$DB AP_PHY24=phy1 AP_PHY5=phy0 sh "$O/usr/libexec/patronus/ap" airtime 2>&1)
[ "$(cat "$DB/phy1/aql_enable")" = 1 ] && [ "$(cat "$DB/phy1/aql_txq_limit")" = "3 1500 4000" ] && [ "$(cat "$DB/phy1/airtime_flags")" = 0 ] \
  && [ "$(cat "$DB/phy0/aql_txq_limit")" = "3 5000 12000" ] \
  && ok "ap airtime: per-band queue limits (2.4 GHz 1500/4000 us, 5 GHz defaults), fairness off, no restart" || { no "ap airtime: $ao"; head "$DB"/phy*/*; }
# image defaults (board.sh): 2.4 GHz 2500/5000 us, 5 GHz 5000/12000 us; a bad 2.4 GHz value falls back to the 2.4 GHz default
printf '. %s\nAP_SSIDS=m\n' "$O/etc/patronus/board.sh" > "$A/board-aird.sh"
ao=$(PATH=$FA:$PATH AP_BOARD=$A/board-aird.sh AP_DEBUGFS=$DB AP_PHY24=phy1 AP_PHY5=phy0 sh "$O/usr/libexec/patronus/ap" airtime 2>&1)
[ "$(cat "$DB/phy1/aql_txq_limit")" = "3 2500 5000" ] && [ "$(cat "$DB/phy0/aql_txq_limit")" = "3 5000 12000" ] && [ "$(cat "$DB/phy1/airtime_flags")" = 3 ] \
  && ok "ap airtime: image defaults 2.4 GHz 2500/5000 us, 5 GHz 5000/12000 us" || no "ap airtime defaults: $ao"
printf '. %s\nAP_SSIDS=m\nAP_AQL_LOW24=x AP_AQL_HIGH24=9\n' "$O/etc/patronus/board.sh" > "$A/board-airx.sh"
: > "$DB/phy1/aql_txq_limit"
ao=$(PATH=$FA:$PATH AP_BOARD=$A/board-airx.sh AP_DEBUGFS=$DB AP_PHY24=phy1 AP_PHY5=phy0 sh "$O/usr/libexec/patronus/ap" airtime 2>&1)
[ "$(cat "$DB/phy1/aql_txq_limit")" = "3 2500 5000" ] && ok "ap airtime: an invalid 2.4 GHz limit falls back to the 2.4 GHz default" || no "ap airtime fallback: $ao"
printf '#!/bin/sh\nexit 0\n' > "$FA/iw"; : > "$DB/phy1/aql_txq_limit"
ao=$(PATH=$FA:$PATH AP_BOARD=$A/board-air.sh AP_DEBUGFS=$DB AP_PHY24=phy1 AP_PHY5=phy0 sh "$O/usr/libexec/patronus/ap" airtime 2>&1)
case "$ao" in *"no airtime queue limit"*) [ ! -s "$DB/phy1/aql_txq_limit" ] && ok "ap airtime: a driver without AQL (stock modules) is left alone, said so" || no "ap airtime wrote without AQL";;
  *) no "ap airtime without AQL: $ao";; esac
# guest filter: nft bridge table from ap.env; none -> no table
printf '. %s\nAP_SSIDS="m g i"\nGUEST_g=1 BANDS_g=24 GUEST_i=1\n' "$O/etc/patronus/board.sh" > "$A/board-g.sh"
gr=$(AP_BOARD=$A/board-g.sh AP_GUEST_NETS4=192.0.2.0/24 AP_GUEST_NETS6=2001:db8:1:2::/64 AP_GUEST_GW=192.0.2.1 AP_GUEST_RESOLV=/dev/null \
  sh "$O/usr/libexec/patronus/ap-guest" render 2>&1)
case "$gr" in *'elements = { "wl24-g", "wl24-i", "wl5-i" }'*'192.0.2.0/24'*'2001:db8:1:2::/64'*'set ok4 { type ipv4_addr; elements = { 192.0.2.1 } }'*'iifname @ports ip daddr @lan4 drop'*'iifname @ports meta l4proto { tcp, udp } drop'*)
  ok "ap-guest: guest ports, LAN networks, gateway exception and the no-access-to-this-unit rule";; *) no "ap-guest render: $gr";; esac
command -v nft > /dev/null && { printf '%s\n' "$gr" > "$A/guest.nft"; nft -c -f "$A/guest.nft" > "$A/nft.out" 2>&1 \
  && ok "ap-guest: nft accepts the rendered ruleset (nft -c)" || { grep -q 'Operation not permitted\|Permission' "$A/nft.out" && sk "nft -c needs CAP_NET_ADMIN" || { no "ap-guest: nft -c"; cat "$A/nft.out"; }; }; } || sk "ap-guest: no nft on this host"
printf '. %s\nAP_SSIDS="m"\n' "$O/etc/patronus/board.sh" > "$A/board-ng.sh"
AP_BOARD=$A/board-ng.sh sh "$O/usr/libexec/patronus/ap-guest" render > /dev/null 2>&1 && no "ap-guest: rendered a table without guest networks" || ok "ap-guest: no guest network, no filter"
# LEDs: off = trigger none + brightness 0; on = the boot defaults back
L=$A/leds; mkdir -p "$L/sys/green:status" "$L/sys/blue:wlan"; echo 'none [default-on] timer' > "$L/sys/green:status/trigger"; echo 1 > "$L/sys/green:status/brightness"
echo '[none] timer' > "$L/sys/blue:wlan/trigger"; echo 255 > "$L/sys/blue:wlan/brightness"
echo LEDS=off > "$L/env"; LEDS_SYSFS=$L/sys LEDS_ENV=$L/env LEDS_RUN=$L/run sh "$O/usr/libexec/patronus/leds" apply > /dev/null
[ "$(cat "$L/sys/green:status/trigger")" = none ] && [ "$(cat "$L/sys/blue:wlan/brightness")" = 0 ] && ok "leds: off" || no "leds: off did not switch them off"
echo LEDS=on > "$L/env"; LEDS_SYSFS=$L/sys LEDS_ENV=$L/env LEDS_RUN=$L/run sh "$O/usr/libexec/patronus/leds" apply > /dev/null
[ "$(cat "$L/sys/green:status/trigger")" = default-on ] && [ "$(cat "$L/sys/blue:wlan/brightness")" = 255 ] && ok "leds: on restores the boot triggers/brightness" \
  || no "leds: on: $(cat "$L/sys/green:status/trigger") $(cat "$L/sys/blue:wlan/brightness")"
lo=$(LEDS_SYSFS=$L/none LEDS_ENV=$L/env LEDS_RUN=$L/run sh "$O/usr/libexec/patronus/leds" apply); case "$lo" in *"none in"*) true;; *) false;; esac && ok "leds: a device without LEDs is left alone" || no "leds: no-LED case"
# scheduled restart: OFF by default; OpenRC = crontab line + patronus-crond in default; systemd = timer drop-in + enable
S=$A/rs; mkdir -p "$S/bin" "$S/sd"
for c in rc-update rc-service systemctl logger; do printf '#!/bin/sh\necho "%s $*" >> %s/calls\n' "$c" "$S" > "$S/bin/$c"; chmod +x "$S/bin/$c"; done
printf 'RESTART=weekly RESTART_TIME=04:05 RESTART_DAY=mon\n' > "$S/env"
PATH=$S/bin:$PATH RS_ENV=$S/env RS_CRONTAB=$S/crontab RS_INIT=openrc sh "$O/usr/libexec/patronus/restart-schedule" apply > "$S/out" 2>&1
grep -qx '5 4 \* \* 1 /usr/libexec/patronus/scheduled-restart # patronus-restart' "$S/crontab" && grep -q 'rc-update add patronus-crond default' "$S/calls" \
  && ok "restart-schedule (OpenRC): weekly crontab line, crond enabled" || { no "restart-schedule openrc"; cat "$S/crontab" "$S/calls" "$S/out"; }
printf 'RESTART=off\n' > "$S/env"; PATH=$S/bin:$PATH RS_ENV=$S/env RS_CRONTAB=$S/crontab RS_INIT=openrc sh "$O/usr/libexec/patronus/restart-schedule" apply > /dev/null 2>&1
! grep -q patronus-restart "$S/crontab" && grep -q 'rc-update del patronus-crond default' "$S/calls" && ok "restart-schedule (OpenRC): off removes the line and crond" || no "restart-schedule openrc off"
printf 'RESTART=daily RESTART_TIME=23:30\n' > "$S/env"; : > "$S/calls"
PATH=$S/bin:$PATH RS_ENV=$S/env RS_SYSTEMD_DIR=$S/sd RS_INIT=systemd sh "$O/usr/libexec/patronus/restart-schedule" apply > /dev/null 2>&1
grep -qx 'OnCalendar=\*-\*-\* 23:30:00' "$S/sd/patronus-restart.timer.d/schedule.conf" 2>/dev/null && grep -q 'systemctl enable --now patronus-restart.timer' "$S/calls" \
  && ok "restart-schedule (systemd): OnCalendar drop-in, timer enabled" || { no "restart-schedule systemd"; cat "$S/sd/patronus-restart.timer.d/schedule.conf" "$S/calls"; }
[ -x "$D/overlay-openrc/etc/init.d/patronus-crond" ] && [ -f "$D/overlay-systemd/etc/systemd/system/patronus-restart.timer" ] \
  && [ ! -e "$D/overlay-systemd/etc/systemd/system/timers.target.wants/patronus-restart.timer" ] \
  && ok "parity: scheduled restart patronus-crond (OpenRC) = patronus-restart.timer (systemd), neither on by default" || no "scheduled restart parity"
# address trial: a trial that was never confirmed before a restart is undone at boot (the unit cannot be stranded)
R2=$A/addr; mkdir -p "$R2/run"; printf '#!/bin/sh\necho "ip $*" >> %s/calls\n' "$R2" > "$R2/ip"; printf '#!/bin/sh\n' > "$R2/udhcpc"; chmod +x "$R2/ip" "$R2/udhcpc"
echo "AP_ADDR=198.51.100.7/24 AP_GW=198.51.100.1" > "$R2/ap.env"; echo "AP_ADDR=" > "$R2/ap.env.addr-prev"; echo 100 > "$R2/ap.env.addr-pending"
PATH=$R2:$PATH AP_ENV=$R2/ap.env AP_ADDR_RUN=$R2/run AP_ADDR_TMP=$R2 AP_ADDR_IP=$R2/ip AP_ADDR_DHCP=$R2/udhcpc sh "$O/usr/libexec/patronus/ap-addr" boot > "$R2/out" 2>&1
[ "$(cat "$R2/ap.env")" = "AP_ADDR=" ] && [ ! -e "$R2/ap.env.addr-pending" ] && ! grep -q 198.51.100.7 "$R2/calls" 2>/dev/null \
  && ok "ap-addr: an unconfirmed address change is undone at the next boot" || { no "ap-addr boot revert"; cat "$R2/out" "$R2/calls" 2>/dev/null; }
echo "AP_ADDR=192.0.2.9/24 AP_GW=192.0.2.1 AP_DNS='192.0.2.1 192.0.2.2'" > "$R2/ap.env"; : > "$R2/calls"
PATH=$R2:$PATH AP_ENV=$R2/ap.env AP_ADDR_RUN=$R2/run AP_ADDR_TMP=$R2 AP_ADDR_IP=$R2/ip AP_ADDR_DHCP=$R2/udhcpc sh "$O/usr/libexec/patronus/ap-addr" boot > /dev/null 2>&1
grep -q 'ip addr add 192.0.2.9/24 dev br-lan' "$R2/calls" && grep -q 'ip route replace default via 192.0.2.1 dev br-lan' "$R2/calls" \
  && ok "ap-addr: static address + gateway at boot" || { no "ap-addr static boot"; cat "$R2/calls"; }
PATH=$R2:$PATH AP_ENV=$R2/ap.env AP_ADDR_RUN=$R2/run AP_ADDR_TMP=$R2 sh "$O/usr/libexec/patronus/ap-addr" confirm > /dev/null 2>&1 && no "ap-addr: confirm without a trial succeeded" || ok "ap-addr: confirm refuses when nothing is pending"

# boot never waits for the router (power-loss boot 2026-12-10): a DHCP unit has its fallback addresses at once and the DHCP client runs
# detached for ever; a client that never gets an answer does not hold `boot`
R3=$A/addr-dhcp; mkdir -p "$R3/run" "$R3/net"; printf '#!/bin/sh\necho "ip $*" >> %s/calls\n' "$R3" > "$R3/ip"; printf '#!/bin/sh\necho "udhcpc $*" >> %s/calls\nsleep 20\n' "$R3" > "$R3/udhcpc"; chmod +x "$R3/ip" "$R3/udhcpc"
echo "AP_ADDR=" > "$R3/ap.env"; echo "192.0.2.77/24 192.0.2.1 192.0.2.1" > "$R3/net/last-lease"; : > "$R3/calls"
t0=$(date +%s); PATH=$R3:$PATH AP_ENV=$R3/ap.env AP_ADDR_RUN=$R3/run AP_ADDR_TMP=$R3 AP_ADDR_NET=$R3/net AP_ADDR_IP=$R3/ip AP_ADDR_DHCP=$R3/udhcpc sh "$O/usr/libexec/patronus/ap-addr" boot > "$R3/out" 2>&1; t1=$(date +%s); sleep 1
[ $((t1 - t0)) -lt 5 ] && grep -q 'ip addr add 192.0.2.77/24 dev br-lan' "$R3/calls" && grep -q 'ip addr add 169.254.[0-9]*.[0-9]*/16 dev br-lan' "$R3/calls" && grep -q 'udhcpc -f -i br-lan' "$R3/calls" \
  && grep -qx '192.0.2.77/24' "$R3/run/ap-addr.fallback" && ok "ap-addr: DHCP unit boots in $((t1 - t0)) s with last-lease + link-local fallback addresses and a detached, endless DHCP client" || { no "ap-addr dhcp fallback"; cat "$R3/out" "$R3/calls"; }
grep -q 'fallback()' "$O/usr/share/udhcpc/default.script" && grep -q 'deconfig).*fallback' "$O/usr/share/udhcpc/default.script" && ok "udhcpc script: fallback addresses come back when the lease is lost" || no "udhcpc script fallback"
# config-guard: settings that fail the checks are replaced by the last good copy, atomically; nothing is invented when there is no copy
G=$A/guard; mkdir -p "$G/good" "$G/root"; G_E="GUARD_ENV=$G/ap.env GUARD_KEYS=$G/keys GUARD_GOOD=$G/good GUARD_TMP=$G"
KEY1='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGwm3UzQwVbNsTLZjqhFvcw1hF1VZL9Wz4cJ0Ix3DhRo owner'
printf 'AP_SSIDS="a b"\nSSID_a="Net A" KEY_a="passphrase-a" SEC_a=wpa2\nSSID_b="Net B" KEY_b="passphrase-b"\n' > "$G/ap.env"; echo "$KEY1" > "$G/keys"
env $G_E sh "$O/usr/libexec/patronus/config-guard" snapshot; cmp -s "$G/ap.env" "$G/good/ap.env" && cmp -s "$G/keys" "$G/good/authorized_keys" && ok "config-guard: snapshot keeps the last good ap.env and authorized_keys" || no "config-guard snapshot"
cp "$G/ap.env" "$G/ap.env.orig"; printf 'AP_SSIDS="a b"\nSSID_a="Net A" KEY_a="passphra' > "$G/ap.env"; : > "$G/keys"
env $G_E sh "$O/usr/libexec/patronus/config-guard" boot > "$G/out" 2>&1
cmp -s "$G/ap.env" "$G/ap.env.orig" && [ "$(cat "$G/keys")" = "$KEY1" ] && ls "$G"/ap.env.bad-* > /dev/null 2>&1 && grep -q 'CONFIG-RESTORED ap.env' "$G/boot-times" && grep -q 'CONFIG-RESTORED authorized_keys' "$G/boot-times" \
  && ok "config-guard: a cut-off ap.env and an empty authorized_keys are replaced by the last good copies (damaged ones kept as .bad-*)" || { no "config-guard restore"; cat "$G/out" "$G/boot-times"; }
rm -f "$G/ap.env"; env $G_E sh "$O/usr/libexec/patronus/config-guard" boot > /dev/null 2>&1; cmp -s "$G/ap.env" "$G/ap.env.orig" && ok "config-guard: a missing ap.env comes back from the last good copy" || no "config-guard missing file"
printf 'AP_SSIDS="a"\nSSID_a="Net A" KEY_a="short" SEC_a=wpa2\n' > "$G/ap.env"; env $G_E sh "$O/usr/libexec/patronus/config-guard" snapshot; cmp -s "$G/good/ap.env" "$G/ap.env.orig" && ok "config-guard: a file that fails the checks is never taken as the last good copy" || no "config-guard bad snapshot"
rm -rf "$G/good"; env $G_E sh "$O/usr/libexec/patronus/config-guard" boot > /dev/null 2>&1; grep -q 'KEY_a="short"' "$G/ap.env" && grep -q CONFIG-DAMAGED-NO-COPY "$G/boot-times" && ok "config-guard: damaged file and no good copy: left alone, loudly marked" || no "config-guard no copy"
# ap-boot: hostapd tried again until it is on air, alternating the current and the last good settings; never a pre-start scan
P=$A/apboot; mkdir -p "$P/run"; printf '#!/bin/sh\n[ "$1" = start ] || exit 0\nn=$(cat %s/n 2>/dev/null || echo 0); n=$((n+1)); echo $n > %s/n; [ -n "$AP_COORD_NOPLAN" ] || echo "plan not skipped" >> %s/err\n[ $n -ge 3 ] && { sleep 30 & echo $! > %s/run/hostapd-ap5.pid; }\nexit 0\n' "$P" "$P" "$P" "$P" > "$P/ap"
printf '#!/bin/sh\necho "$*" >> %s/guard\nexit 0\n' "$P" > "$P/guard"; echo 'AP_SSIDS=x' > "$P/board.sh"; chmod +x "$P/ap" "$P/guard"
AP_BOOT_AP=$P/ap AP_BOOT_GUARD=$P/guard AP_BOARD=$P/board.sh AP_BOOT_TMP=$P AP_BOOT_RUN=$P/run AP_BOOT_RETRY=1 AP_BOOT_WAIT=1 AP_BOOT_GOOD=0 sh "$O/usr/libexec/patronus/ap-boot" > "$P/out" 2>&1; kill "$(cat "$P/run/hostapd-ap5.pid" 2>/dev/null)" 2>/dev/null
[ "$(cat "$P/n")" = 3 ] && [ ! -e "$P/err" ] && grep -q 'wifi-on-air try 3' "$P/boot-times" && [ "$(grep -c WIFI-START-FAILED "$P/boot-times")" = 2 ] && grep -q 'use-last-good' "$P/guard" && grep -q snapshot "$P/guard" \
  && ok "ap-boot: hostapd retried (3 tries), last good settings tried in between, no pre-start scan, settings kept as last good once on air" || { no "ap-boot retry"; cat "$P/out" "$P/boot-times" "$P/guard"; }
# `ap start`: a bare `wait` in start_all would wait for the Wi-Fi guard daemon (started a few lines earlier, never exits) when both radios are already registered: that boot never reached hostapd
! grep -n '^ *wait *$' "$O/usr/libexec/patronus/ap" > /dev/null && ok "ap: start_all waits only for its own scan jobs (no bare wait: the Wi-Fi guard daemon never exits)" || no "ap: bare wait in start_all"
# the board service never waits for Wi-Fi, DHCP or a peer; sshd/dropbear is ordered BEFORE it and needs nothing
grep -q 'ap-boot.*&$' "$O/usr/libexec/patronus/board-network" && ! grep -q '^ *\(/usr/libexec/patronus/\)\?ap start' "$O/usr/libexec/patronus/board-network" && grep -q '^depend() { before net; }' "$D/overlay-openrc/etc/init.d/sshd" && ! grep -q 'need net' "$D/overlay-openrc/etc/init.d/sshd" \
  && ! grep -q 'After=patronus-network' "$D/overlay-systemd/etc/systemd/system/patronus-sshd.service" && ok "boot order: Wi-Fi start detached from board-network; ssh needs neither the network service nor an address (OpenRC and systemd)" || no "boot order: ssh/Wi-Fi gated by the network service"

# the trial guard's network check: fallback addresses without a router are healthy (a dead router must not revert a trial image)
G2=$A/guardnet; mkdir -p "$G2"; printf '#!/bin/sh\ncase "$*" in "-4 -o addr show") echo "2: br-lan    inet 169.254.0.16/16 scope link br-lan";; "-4 route show default") ;; esac\n' > "$G2/ip"; chmod +x "$G2/ip"
sed -n '/^c_network() {/,/^}/p' "$O/usr/sbin/patronus-guard" > "$G2/fn.sh"
[ "$(PATH=$G2:$PATH GUARD_NET_PING=gateway sh -c ". $G2/fn.sh; c_network && echo healthy")" = healthy ] && ok "patronus-guard: link-local fallback address and no default route = network check passes (the router being gone is not a failed image)" || no "patronus-guard c_network without router"

# 2026-12-10: the DEFAULT judges a trial image on the unit's own health only: a default route whose gateway is silent (house power cut,
# router still down) must not fail the trial and revert to the previous image
G3=$A/guardnet2; mkdir -p "$G3"; printf '#!/bin/sh\ncase "$*" in "-4 -o addr show") echo "2: br-lan    inet 10.1.2.3/24 scope global br-lan";; "-4 route show default") echo "default via 10.1.2.1 dev br-lan";; esac\n' > "$G3/ip"; printf '#!/bin/sh\nexit 1\n' > "$G3/ping"; chmod +x "$G3/ip" "$G3/ping"
sed -n '/^c_network() {/,/^}/p' "$O/usr/sbin/patronus-guard" > "$G3/fn.sh"
grep -q ': "${GUARD_NET_PING:=none}"' "$O/usr/sbin/patronus-guard" && [ "$(PATH=$G3:$PATH GUARD_NET_PING=none GUARD_PING_TIMEOUT=1 sh -c ". $G3/fn.sh; c_network && echo healthy")" = healthy ] && [ "$(PATH=$G3:$PATH GUARD_NET_PING=gateway GUARD_PING_TIMEOUT=1 sh -c ". $G3/fn.sh; c_network || echo unhealthy")" != healthy ] \
  && ok "patronus-guard: default network check ignores a silent gateway (own address is enough); gateway ping is opt-in" || no "patronus-guard default network check"

# a PROVEN image (pat_state=ok: confirmed before, nothing flashed since) is never judged at boot, whatever the uplink does: no trial
# marker, no checks, no watchdog, no revert; only a trial image (pat_state=trial) is
GB=$A/gboot; mkdir -p "$GB/run" "$GB/data" "$GB/conf" "$GB/bin"; : > "$GB/env"; echo ok > "$GB/state"
printf '#!/bin/sh\nfor a; do n=$a; done\ncase "$n" in pat_state) cat %s/state;; pat_ver) echo 1;; bootcmd) echo "run pat_boot; bootipq; run pat_failed";; esac\nexit 0\n' "$GB" > "$GB/bin/fw_printenv"; chmod +x "$GB/bin/fw_printenv"
printf 'ok\n' > "$GB/state"
env GUARD_ENABLED=0 GUARD_CONF_DIR="$GB/conf" GUARD_RUN="$GB/run" PATRONUS_DATA="$GB/data" GUARD_ENV_MTD="$GB/env" FW_PRINTENV="$GB/bin/fw_printenv" FW_SETENV=true sh "$O/usr/sbin/patronus-guard" boot > "$GB/out" 2>&1
[ ! -e "$GB/run/guard-trial" ] && ok "patronus-guard boot: a proven image (pat_state=ok) starts no trial checks (an absent uplink can never revert it)" || { no "patronus-guard boot judged a proven image"; cat "$GB/out"; }

# 3b. ath11k-caldata: writes the calibration to a writable path (the root is read-only), fails loudly when it cannot
CD=$W/cal; mkdir -p "$CD/ro"; head -c 131072 /dev/urandom > "$CD/art"
grep -q '^OUT=${CALDATA_OUT:-/run/firmware/' "$O/usr/libexec/patronus/ath11k-caldata" && ok "caldata: default output is under /run/firmware (tmpfs), not the squashfs root" \
  || no "caldata: default output is not under /run/firmware"
grep -q 'firmware_class/parameters/path' "$O/usr/libexec/patronus/early" && ok "early: firmware_class.path points at the tmpfs firmware dir" || no "early: firmware_class.path not set"
e_cal=$(grep -n 'ath11k-caldata' "$O/usr/libexec/patronus/early" | grep -v '^ *[0-9]*:#' | head -1 | cut -d: -f1); e_km=$(grep -n 'mark modules-loaded' "$O/usr/libexec/patronus/early" | cut -d: -f1)
[ -n "$e_cal" ] && [ -n "$e_km" ] && [ "$e_cal" -lt "$e_km" ] && ok "early: calibration is generated before the kmods load" || no "early: calibration runs after the kmods (cal=$e_cal kmods=$e_km)"
grep -q 'rmmod ath11k' "$O/usr/libexec/patronus/early" && no "early: still rmmods ath11k (crashes the board)" || ok "early: never rmmods ath11k"
if CALDATA_ART=$CD/art CALDATA_LABEL=94:00:5e:10:20:d4 CALDATA_OUT=$CD/w/ath11k/IPQ6018/hw1.0/cal.bin sh "$O/usr/libexec/patronus/ath11k-caldata" > "$CD/out" 2>&1 \
   && [ "$(wc -c < "$CD/w/ath11k/IPQ6018/hw1.0/cal.bin")" = 65536 ]; then ok "caldata: writes 64 KiB to a writable path (directories created)"; else no "caldata: write to a writable path failed"; cat "$CD/out"; fi
m0=$(od -An -tx1 -j14 -N6 "$CD/w/ath11k/IPQ6018/hw1.0/cal.bin" 2>/dev/null | tr -d ' \n')
[ "$m0" = 94005e1020d7 ] && ok "caldata: radio 0 MAC = label + 3 patched in" || no "caldata: radio 0 MAC is $m0"
# label MAC as in the early boot (before the Ethernet kmod probes): no mac-address property yet, a zero
# local-mac-address placeholder, the real MAC only in the ART nvmem cell (phandle -> fixed-layout cell -> partition)
FDT=$CD/dt; mkdir -p "$FDT/aliases" "$FDT/soc@0/dp1" "$FDT/soc@0/nand/partitions/partition@980000/nvmem-layout/macaddr@0" "$FDT/soc@0/nand/partitions/partition@980000/nvmem-layout/macaddr@6" "$CD/parts"
printf '/soc@0/dp1\0' > "$FDT/aliases/label-mac-device"; printf '\0\0\0\0\0\0' > "$FDT/soc@0/dp1/local-mac-address"; printf '\0\0\0\042' > "$FDT/soc@0/dp1/nvmem-cells"
L6=$FDT/soc@0/nand/partitions/partition@980000; printf '0:art\0' > "$L6/label"
printf '\0\0\0\042' > "$L6/nvmem-layout/macaddr@0/phandle"; printf '\0\0\0\0\0\0\0\006' > "$L6/nvmem-layout/macaddr@0/reg"
printf '\0\0\0\043' > "$L6/nvmem-layout/macaddr@6/phandle"; printf '\0\0\0\006\0\0\0\006' > "$L6/nvmem-layout/macaddr@6/reg"
printf '\224\000\136\020\040\324\224\000\136\020\040\325' > "$CD/parts/0:art"; head -c 4084 /dev/zero >> "$CD/parts/0:art"; tail -c +4097 "$CD/art" >> "$CD/parts/0:art"
CAL() { env CALDATA_ART="$CD/parts/0:art" CALDATA_DT="$FDT" CALDATA_PARTS="$CD/parts" CALDATA_OUT="$CD/$1.bin" sh "$O/usr/libexec/patronus/ath11k-caldata"; }
if CAL nv > "$CD/out" 2>&1 && grep -q 'label MAC from nvmem' "$CD/out"; then ok "caldata: label MAC read from the nvmem cell before the Ethernet driver probes"; else no "caldata: nvmem label MAC"; cat "$CD/out"; fi
m0=$(od -An -tx1 -j14 -N6 "$CD/nv.bin" 2>/dev/null | tr -d ' \n'); m1=$(od -An -tx1 -j20 -N6 "$CD/nv.bin" 2>/dev/null | tr -d ' \n')
[ "$m0" = 94005e1020d7 ] && [ "$m1" = 94005e1020d6 ] && ok "caldata: radio MACs = nvmem label + 3 / + 2" || no "caldata: radio MACs from nvmem label are $m0 / $m1"
printf '\224\000\136\020\040\330' > "$FDT/soc@0/dp1/mac-address"
CAL prop > "$CD/out" 2>&1; m0=$(od -An -tx1 -j14 -N6 "$CD/prop.bin" 2>/dev/null | tr -d ' \n')
grep -q 'label MAC from mac-address' "$CD/out" && [ "$m0" = 94005e1020db ] && ok "caldata: a mac-address property (driver already probed) wins" || { no "caldata: mac-address property not used ($m0)"; cat "$CD/out"; }
rm "$FDT/soc@0/dp1/mac-address" "$FDT/soc@0/dp1/nvmem-cells"
if CAL zero > "$CD/out" 2>&1; then no "caldata: accepted the zero local-mac-address placeholder"; else
  m0=$(od -An -tx1 -j14 -N6 "$CD/zero.bin" 2>/dev/null | tr -d ' \n')
  grep -q 'no valid label MAC' "$CD/out" && [ "$m0" != 000000000003 ] && ok "caldata: an all-zero label MAC is refused (non-zero exit, nothing patched)" || { no "caldata: zero label handling ($m0)"; cat "$CD/out"; }; fi
chmod 555 "$CD/ro"
if [ "$(id -u)" != 0 ]; then
  if CALDATA_ART=$CD/art CALDATA_LABEL=94:00:5e:10:20:d4 CALDATA_OUT=$CD/ro/cal.bin sh "$O/usr/libexec/patronus/ath11k-caldata" > "$CD/out" 2>&1; then no "caldata: exit 0 on a read-only path"
  else grep -q 'not writable' "$CD/out" && ok "caldata: a read-only path fails loudly (non-zero, says why)" || { no "caldata: read-only path failed silently"; cat "$CD/out"; }; fi
else sk "caldata read-only case (running as root)"; fi
chmod 755 "$CD/ro"

# 4. patronus-flash / upgrade-install guards against synthetic images and a fake UBI
t "upgrade-install: the install-time watchdog feeder exists only for a trial boot (the watchdog is armed by userspace otherwise)" sh -c "grep -q 'patronus.trial=\*)' $O/usr/libexec/patronus/upgrade-install && grep -q 'watchdog -t 5 -T 60 /dev/watchdog' $O/usr/libexec/patronus/upgrade-install"
t "the install feeder runs from the RAM copy through the RAM musl loader (one from the old root pins the root volume: ubiblock -r busy)" sh -c "grep -q '/mnt/lib/ld-musl-.*--library-path /mnt/lib /mnt/bin/busybox watchdog' $O/usr/libexec/patronus/upgrade-install && ! grep -qE '^ *(command -v watchdog.*)?&? *watchdog -t' $O/usr/libexec/patronus/upgrade-install && [ \$(grep -n 'busybox watchdog' $O/usr/libexec/patronus/upgrade-install | cut -d: -f1) -gt \$(grep -n 'ln -sf busybox' $O/usr/libexec/patronus/upgrade-install | head -1 | cut -d: -f1) ]"
if command -v mksquashfs >/dev/null && command -v unsquashfs >/dev/null; then
  F=$W/flash; mkdir -p "$F/bin" "$F/data"; LIB=$O/usr/libexec/patronus
  cat > "$F/bin/ubinfo" <<'EOF'
#!/bin/sh
# fake ubinfo: kernel = volume 0 (42 LEBs), rootfs = volume 1 (FAKE_ROOT_LEBS), FAKE_AVAIL free LEBs
case "${2:-}" in
  -N) case "$3" in kernel) echo "Volume ID:   ${FAKE_KID:-0} (on ubi0)"; echo "Name:   kernel"; echo "Size:     42 LEBs (5332992 bytes, 5.0 MiB)";;
                   rootfs) echo "Volume ID:   ${FAKE_RID:-1} (on ubi0)"; echo "Name:   rootfs"; echo "Size:     ${FAKE_ROOT_LEBS:-160} LEBs (x bytes)";;
                   *) exit 1;; esac;;
  -a) echo "Volume ID:   0 (on ubi0)"; echo "Name:   kernel"; echo "Size:  42 LEBs";;
  *) echo "Amount of available logical eraseblocks: ${FAKE_AVAIL:-10} (1269760 bytes, 1.2 MiB)";;
esac
EOF
  chmod +x "$F/bin/ubinfo"; tr ' ' '\0' <<EOF > "$F/compat"
glinet,gl-ax1800 qcom,ipq6018
EOF
  printf 'linux,dummy-virt\0' > "$F/compat-other"
  # release signing: a throwaway "release" key (its keyring plays the box's FW_KEYRING) and a foreign key
  KR=$F/keyring.gpg
  mkkey() { g=$F/gpg-$1; mkdir -p "$g"; chmod 700 "$g"
    gpg --homedir "$g" ${MKTIME:+--faked-system-time $MKTIME} --batch --pinentry-mode loopback --passphrase '' --quick-gen-key "test $1 <$1@example.invalid>" ed25519 sign 1d >/dev/null 2>&1; }
  if command -v gpg >/dev/null && command -v gpgv >/dev/null; then
    mkkey rel; mkkey foreign; gpg --homedir "$F/gpg-rel" --batch --export > "$KR"
  else no "gpg/gpgv missing: the release signature cases cannot run (install gnupg gpgv)"; fi
  # sigfor KEY FILE: binary detached signature of FILE on stdout
  sigfor() { gpg --homedir "$F/gpg-$1" ${SIGTIME:+--faked-system-time $SIGTIME} --batch --pinentry-mode loopback --passphrase '' --detach-sign --output - "$2" 2>/dev/null; }
  # mkimg NAME [board-in-release] [meta-board] [dist] [init]
  mkimg() { n=$1; rb=${2:-glinet,gl-ax1800}; mb=${3:-glinet,gl-ax1800}; dist=${4:-Patronus}; init=${5:-openrc}
    s=$F/src-$n; rm -rf "$s"; mkdir -p "$s/r/etc" "$s/r/usr/sbin" "$s/t/sysupgrade-glinet_gl-ax1800"
    printf 'PATRONUS_TIER=embedded\nBOARD=%s\nBUILD=%s\nINIT=%s\n' "$rb" "$n" "$init" > "$s/r/etc/patronus-release"; echo "INIT=$init" > "$s/r/etc/patronus-init"
    for b in patronus-init patronus-flash etphonehome; do echo x > "$s/r/usr/sbin/$b"; done
    T=$s/t/sysupgrade-glinet_gl-ax1800
    mksquashfs "$s/r" "$T/root" -quiet -noappend -all-root >/dev/null; printf '\320\015\376\355' > "$T/kernel"; head -c 300000 /dev/urandom >> "$T/kernel"
    cp "$s/r/etc/patronus-release" "$T/patronus-release"; [ -n "${TREL:-}" ] && sed -i "s/^BOARD=.*/BOARD=$TREL/" "$T/patronus-release"; echo "CONTROL" > "$T/CONTROL"; (cd "$T" && sha256sum kernel root > patronus.sha256)
    (cd "$s/t" && tar cf "$F/$n.tar" sysupgrade-glinet_gl-ax1800)
    # SIGN=rel (default) | foreign | none: who signs patronus.sha256 (the signature rides in the metadata as patronus_sig)
    : > "$s/sig"; [ "${SIGN:-rel}" = none ] || sigfor "${SIGN:-rel}" "$T/patronus.sha256" > "$s/sig"
    [ "$mb" = none ] || python3 - "$F/$n.tar" "$mb" "$dist" "$D/fwmeta.py" "$s/sig" <<'PY'
import base64, importlib.util, json, sys
spec = importlib.util.spec_from_file_location("fwmeta", sys.argv[4]); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
data = open(sys.argv[1], "rb").read()
meta = {"metadata_version": "1.1", "compat_version": "1.0", "supported_devices": [sys.argv[2]], "version": {"dist": sys.argv[3], "version": "t"}}
sig = open(sys.argv[5], "rb").read()
if sig:
    meta["patronus_sig"] = base64.b64encode(sig).decode()
payload = b"\0" * 8 + (json.dumps(meta) + "\n").encode()
open(sys.argv[1], "ab").write(payload + m.trailer_for(data, payload))
PY
    echo "$F/$n.tar"; }
  PF() { env PATH="$F/bin:$PATH" PATRONUS_DATA="$F/data" PATRONUS_LIB="$LIB" PATRONUS_DT_COMPAT="${COMPAT:-$F/compat}" FW_UBINFO="$F/bin/ubinfo" FW_KEYRING="${KEYRING:-$KR}" sh "$O/usr/sbin/patronus-flash" "$@"; }
  good=$(mkimg good)
  t "fwmeta.py reads the test metadata back" python3 "$D/fwmeta.py" show "$good"
  t "flash check: good image" PF check "$good"
  COMPAT=$F/compat-other tn_msg "flash check: refuses on another board" "image is for glinet,gl-ax1800" PF check "$good"
  tn_msg "flash check: refuses an image without metadata" "no image metadata" PF check "$(mkimg nometa glinet,gl-ax1800 none)"
  tn_msg "flash check: refuses metadata for another board" "does not list" PF check "$(mkimg otherboard glinet,gl-ax1800 glinet,gl-mt6000)"
  tn_msg "flash check: refuses an OpenWrt image" "not a Patronus image" PF check "$(mkimg owrt glinet,gl-ax1800 glinet,gl-ax1800 OpenWrt)"
  tn_msg "flash check: refuses a root built for another board" "not for\|not built for" PF check "$(mkimg rootboard glinet,gl-mt6000)"
  tn_msg "flash check: refuses a root image built for another board (tar says this board)" "not built for" PF check "$(TREL=glinet,gl-ax1800 mkimg rootonly glinet,gl-mt6000)"
  # release signature: unsigned, signed by another key, a modified root with a re-made patronus.sha256 (the attacker cannot re-sign),
  # a box without the keyring
  tn_msg "flash check: refuses an UNSIGNED image" "not signed" PF check "$(SIGN=none mkimg unsigned)"
  tn_msg "flash check: refuses an image signed by a foreign key" "signature check FAILED" PF check "$(SIGN=foreign mkimg foreign)"
  # no RTC on the board: the early boot re-verifies a staged upgrade while the clock still says 1970, so the release key
  # (and every signature) is "created in the future" for gpgv; that must not fail the check (a unit refused its signed
  # upgrade this way). Same condition on the host: a key and signature made one day ahead of the clock.
  if command -v gpg >/dev/null; then
    FT=$(( $(date +%s) + 86400 )); MKTIME=$FT mkkey future; gpg --homedir "$F/gpg-future" --batch --export > "$F/keyring-future.gpg"
    KEYRING=$F/keyring-future.gpg t "flash check: a key/signature newer than the box clock (no RTC, early boot at 1970) is still good" \
      PF check "$(SIGN=future SIGTIME=$FT mkimg future)"
  fi
  # a key REVOKED by a certificate in the box's keyring: gpgv still prints VALIDSIG next to REVKEYSIG and exits 0, so the
  # check must read the status (a revoked release key has to stop signing images the moment a firmware carrying the
  # revocation is installed). The image is signed first (gpg will not sign with a revoked key), then the key is revoked
  # through a pty (gpg 2.x has no batch revocation).
  if command -v gpg >/dev/null && command -v gpgv >/dev/null && command -v python3 >/dev/null; then
    mkkey revoked; revimg=$(SIGN=revoked mkimg revoked)
    rfpr=$(gpg --homedir "$F/gpg-revoked" --with-colons --list-keys | awk -F: '/^fpr/{print $10; exit}')
    python3 - "$F/gpg-revoked" "$rfpr" "$F/revoked.rev" <<'PY'
import os, pty, sys
home, fpr, out = sys.argv[1:4]
pid, fd = pty.fork()
if pid == 0:
    os.execvp("gpg", ["gpg", "--homedir", home, "--pinentry-mode", "loopback", "--passphrase", "", "--yes", "--output", out, "--gen-revoke", fpr])
os.write(fd, b"y\n0\n\ny\n")          # create it, reason 0 (none), no description, confirm
try:
    while os.read(fd, 4096):
        pass
except OSError:
    pass
os.waitpid(pid, 0)
PY
    gpg --homedir "$F/gpg-revoked" --batch --import "$F/revoked.rev" >/dev/null 2>&1; gpg --homedir "$F/gpg-revoked" --batch --export > "$F/keyring-revoked.gpg"
    if [ -s "$F/revoked.rev" ] && gpg --homedir "$F/gpg-revoked" --with-colons --list-keys | grep '^pub:r:' >/dev/null; then
      KEYRING=$F/keyring-revoked.gpg tn_msg "flash check: refuses an image signed by a REVOKED release key" "REVOKED" PF check "$revimg"
    else no "flash check: could not revoke the test key (gpg pty), the revoked-key case did not run"; fi
  fi
  tm=$F/tampered.tar; rm -rf "$F/tt"; mkdir -p "$F/tt"; tar xf "$good" -C "$F/tt" 2>/dev/null
  printf 'evil' >> "$F/tt/sysupgrade-glinet_gl-ax1800/root"; (cd "$F/tt/sysupgrade-glinet_gl-ax1800" && sha256sum kernel root > patronus.sha256)
  (cd "$F/tt" && tar cf "$tm" sysupgrade-glinet_gl-ax1800); python3 - "$good" "$tm" "$D/fwmeta.py" <<'PY'
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("fwmeta", sys.argv[3]); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
meta = m.read(open(sys.argv[1], "rb").read())          # the good image's metadata, signature included
data = open(sys.argv[2], "rb").read(); payload = b"\0" * 8 + (json.dumps(meta) + "\n").encode()
open(sys.argv[2], "ab").write(payload + m.trailer_for(data, payload))
PY
  tn_msg "flash check: refuses a TAMPERED image (root changed, sha256 re-made, old signature)" "signature check FAILED" PF check "$tm"
  KEYRING=$F/no-such-keyring tn_msg "flash check: refuses when the box has no release keyring" "no release signing key" PF check "$good"
  tn_msg "flash check: refuses a raw squashfs" "no image metadata\|not a tar" PF check "$F/src-good/t/sysupgrade-glinet_gl-ax1800/root"
  c=$F/corrupt.tar; cp "$good" "$c"; python3 - "$c" <<'PY'
import sys
p = sys.argv[1]; b = bytearray(open(p, "rb").read()); i = b.find(b"hsqs"); b[i + 600] ^= 0xFF; open(p, "wb").write(bytes(b))
PY
  tn_msg "flash check: refuses a corrupt root (sha256)" "sha256" PF check "$c"
  x=$F/extra.tar; rm -rf "$F/xx"; cp -r "$F/src-nometa/t" "$F/xx"; echo e > "$F/xx/sysupgrade-glinet_gl-ax1800/extra"
  (cd "$F/xx" && tar cf "$x" sysupgrade-glinet_gl-ax1800); python3 "$D/fwmeta.py" add "$x" glinet,gl-ax1800 --version t
  tn_msg "flash check: refuses an unexpected tar member" "unexpected tar member" PF check "$x"
  if env FAKE_KID=0 FAKE_RID=0 FAKE_ROOT_LEBS=160 PATH="$F/bin:$PATH" PATRONUS_DATA="$F/data" PATRONUS_LIB="$LIB" PATRONUS_DT_COMPAT="$F/compat" FW_UBINFO="$F/bin/ubinfo" FW_KEYRING="$KR" sh "$O/usr/sbin/patronus-flash" check "$good" >"$W/out" 2>&1; then
    no "flash check: accepted volume ids kernel=0 rootfs=0"; else grep -q "rootfs=0" "$W/out" && ok "flash check: refuses a UBI whose rootfs is not volume 1" || { no "flash check: wrong volume ids, wrong message"; cat "$W/out"; }; fi
  # a root that needs more LEBs than volume + free
  big=$(mkimg big); if env FAKE_ROOT_LEBS=0 FAKE_AVAIL=0 PATH="$F/bin:$PATH" PATRONUS_DATA="$F/data" PATRONUS_LIB="$LIB" PATRONUS_DT_COMPAT="$F/compat" FW_UBINFO="$F/bin/ubinfo" FW_KEYRING="$KR" sh "$O/usr/sbin/patronus-flash" check "$big" >"$W/out" 2>&1; then
    no "flash check: accepted an image that does not fit"; else grep -q "more LEBs" "$W/out" && ok "flash check: refuses an image that does not fit the UBI" || { no "flash check: no-room case, wrong message"; cat "$W/out"; }; fi
  t "flash sysupgrade: stages a good image" PF sysupgrade "$good"
  [ -f "$F/data/.upgrade/ready" ] && [ -s "$F/data/.upgrade/root" ] && [ ! -e "$F/data/.upgrade.new" ] && ok "staged: ready marker + parts" || no "staged layout wrong: $(ls -a "$F/data" "$F/data/.upgrade" 2>&1)"
  tn_msg "flash sysupgrade: refuses a second staging" "already staged" PF sysupgrade "$good"
  UV() { env PATH="$F/bin:$PATH" PATRONUS_DATA="$F/data" PATRONUS_LIB="$LIB" PATRONUS_DT_COMPAT="${COMPAT:-$F/compat}" FW_UBINFO="$F/bin/ubinfo" FW_KEYRING="$KR" sh "$LIB/upgrade-install" verify; }
  t "upgrade-install verify: accepts the staged image (early boot re-check)" UV
  COMPAT=$F/compat-other tn "upgrade-install verify: refuses on another board" UV
  [ -d "$F/data/.upgrade-rejected" ] && [ ! -e "$F/data/.upgrade" ] && ok "rejected upgrade moved aside (normal boot goes on)" || no "rejected upgrade not moved aside"
  t "flash sysupgrade: stage again after a rejection" PF sysupgrade "$good"
  [ -s "$F/data/.upgrade/patronus.sha256.sig" ] && ok "staged: the release signature is kept for the boot-time re-check" || no "staged upgrade has no patronus.sha256.sig"
  printf 'x' >> "$F/data/.upgrade/root"; tn "upgrade-install verify: refuses a staged root changed after staging" UV
  t "flash sysupgrade: stage again (2)" PF sysupgrade "$good"
  printf 'x' >> "$F/data/.upgrade/root"; (cd "$F/data/.upgrade" && sha256sum kernel root > patronus.sha256)
  : > "$F/data/upgrade.log"; tn "upgrade-install verify: refuses a staged root + re-made sha256 (release signature)" UV
  grep -q "signature check FAILED" "$F/data/upgrade.log" && ok "upgrade.log names the failed release signature" || { no "upgrade.log lacks the signature failure"; cat "$F/data/upgrade.log"; }
  t "flash sysupgrade: stage again (3)" PF sysupgrade "$good"; rm -f "$F/data/.upgrade/patronus.sha256.sig"
  : > "$F/data/upgrade.log"; tn "upgrade-install verify: refuses a staged upgrade without its signature" UV
  grep -q "not signed" "$F/data/upgrade.log" && ok "upgrade.log says the staged upgrade is not signed" || { no "upgrade.log lacks 'not signed'"; cat "$F/data/upgrade.log"; }
  t "flash cancel" PF cancel; [ ! -e "$F/data/.upgrade" ] && ok "cancel removed the staged upgrade" || no "cancel left the staged upgrade"
  tn_msg "flash: unknown command shows usage" "patronus-flash check" PF frobnicate
else sk "patronus-flash image cases (no mksquashfs/unsquashfs)"; fi

# 5. UBI layout + NAND budget
eval "$(python3 "$ROOT/ci/hw-profile/hwprofile.py" env "$ROOT/profiles/hw/qualcommax-gl-ax1800.toml")"
. "$D/stock.pin"
[ "$HW_OPENWRT_STOCK_SHA256" = "$OWRT_SYSUPGRADE_SHA256" ] && ok "profile stock_sha256 = stock.pin" || no "profile stock_sha256 != stock.pin"
[ "$HW_STOCK_SYSUPGRADE" = "$OWRT_SYSUPGRADE" ] && ok "profile stock image name = stock.pin" || no "profile stock image name != stock.pin ($HW_STOCK_SYSUPGRADE)"
[ "$((HW_NAND_PEB_BYTES - 2 * HW_NAND_MIN_IO))" = "$HW_NAND_LEB_BYTES" ] && ok "profile LEB = PEB - 2 pages" || no "profile LEB inconsistent"
: > "$W/k"; truncate -s 5305856 "$W/k"; : > "$W/r"; truncate -s 25000000 "$W/r"
out=$(sh "$D/nand-budget.sh" "$W/r" "$W/k"); rc=$?
[ $rc = 0 ] && case "$out" in *"920 PEBs - 24 reserved"*"kernel 42 "*"rollback copy "*) true;; *) false;; esac && ok "nand-budget: 25 MB root fits with its rollback copy, stock kernel = 42 LEBs" || no "nand-budget: $out"
truncate -s 100000000 "$W/r"; sh "$D/nand-budget.sh" "$W/r" "$W/k" >/dev/null 2>&1; [ $? = 1 ] && ok "nand-budget: 100 MB root is over budget" || no "nand-budget: 100 MB root not rejected"
if command -v ubinize >/dev/null; then
  printf '\320\015\376\355' > "$W/k"; head -c 400000 /dev/zero >> "$W/k"; printf 'hsqs' > "$W/r"; head -c 900000 /dev/zero >> "$W/r"
  mkcfg() { printf '[kernel]\nmode=ubi\nvol_id=%s\nvol_type=dynamic\nvol_name=kernel\nimage=%s\n[rootfs]\nmode=ubi\nvol_id=%s\nvol_type=dynamic\nvol_name=rootfs\nimage=%s\n[rootfs_data]\nmode=ubi\nvol_id=2\nvol_type=dynamic\nvol_name=rootfs_data\nvol_size=1MiB\n%s\n' "$1" "$W/k" "$2" "$W/r" "$3" > "$W/u.cfg"; }
  mkcfg 0 1 vol_flags=autoresize; ubinize -o "$W/good.ubi" -p 131072 -m 2048 -s 2048 "$W/u.cfg" >/dev/null 2>&1
  t "ubi-layout: ubinize image with the board layout passes" python3 "$D/ubi-layout.py" check "$W/good.ubi"
  t "nand-budget: parts + their factory.ubi agree" sh "$D/nand-budget.sh" "$W/r" "$W/k" "$W/good.ubi"
  mkcfg 1 0 vol_flags=autoresize; ubinize -o "$W/swap.ubi" -p 131072 -m 2048 -s 2048 "$W/u.cfg" >/dev/null 2>&1
  tn_msg "ubi-layout: kernel/rootfs ids swapped is rejected" "has id" python3 "$D/ubi-layout.py" check "$W/swap.ubi"
  mkcfg 0 1 ""; ubinize -o "$W/noar.ubi" -p 131072 -m 2048 -s 2048 "$W/u.cfg" >/dev/null 2>&1
  tn_msg "ubi-layout: rootfs_data without autoresize is rejected" "autoresize" python3 "$D/ubi-layout.py" check "$W/noar.ubi"
  ubinize -o "$W/sub.ubi" -p 131072 -m 2048 -s 512 "$W/u.cfg" >/dev/null 2>&1 && mkcfg 0 1 vol_flags=autoresize && ubinize -o "$W/sub.ubi" -p 131072 -m 2048 -s 512 "$W/u.cfg" >/dev/null 2>&1 \
    && tn_msg "ubi-layout: a sub-page VID offset (wrong LEB size) is rejected" "leb is" python3 "$D/ubi-layout.py" check "$W/sub.ubi"
else sk "ubinize image cases (no ubinize)"; fi

# 3b. boot rollback (patronus-guard): the bootloader script it writes into a U-Boot environment (a file in U-Boot's
#     format, fw_setenv/fw_printenv from u-boot-tools), idempotence, refusal of a non-stock bootcmd, trial arm/confirm
if command -v mkenvimage >/dev/null && command -v fw_printenv >/dev/null; then
  G=$O/usr/sbin/patronus-guard; GC=$W/gconf; GR=$W/grun; mkdir -p $GC $GR $W/gdata
  printf 'bootcmd=bootipq; ping 192.168.1.2; run lfq; bootipq; httpd 192.168.1.1; reset\nbootargs=console=ttyMSM0,115200n8\n' > $W/env.txt
  mkenvimage -s 0x40000 -o $W/env.img $W/env.txt
  cp $O/etc/patronus/boot-guard.board $O/etc/patronus/boot-guard.conf $GC/
  printf 'GUARD_ENV_MTD=%s\nGUARD_UB_VOL="ubi part fs"\n' "$W/env.img" >> $GC/boot-guard.board
  echo BUILD=host-old > $GR/release
  GE="GUARD_CONF_DIR=$GC GUARD_RUN=$GR GUARD_RELEASE=$GR/release PATRONUS_DATA=$W/gdata"
  pe() { fw_printenv -c $GR/fw_env.config -n "$1" 2>/dev/null; }
  t "guard env-install on a stock environment" env $GE sh "$G" env-install
  t "bootcmd = guard prefix + stock boot + pat_failed + stock rest" sh -c "[ \"\$(fw_printenv -c $GR/fw_env.config -n bootcmd)\" = 'run pat_boot; bootipq; run pat_failed; ping 192.168.1.2; run lfq; bootipq; httpd 192.168.1.1; reset' ]"
  t "trial: count down + save BEFORE booting, watchdog + trial flag only for this boot" sh -c "fw_printenv -c $GR/fw_env.config -n pat_trial | grep 'setexpr pat_left \${pat_left} - 1; setexpr pat_boots \${pat_boots} + 1; run pat_save; setenv bootargs \${bootargs} patronus.trial=\${pat_boots} watchdog.handle_boot_enabled=0; run pat_wdt' >/dev/null"
  t "revert: both old parts read into RAM before anything is written, then state reverted + save" sh -c "fw_printenv -c $GR/fw_env.config -n pat_revert | grep 'run pat_vol && run pat_rd_r && run pat_rd_k && run pat_wr_r && run pat_wr_k && setenv pat_state reverted; if test \"\${pat_state}\" = revert; then setenv pat_state revert-failed; fi; run pat_save' >/dev/null"
  t "copy primitives are U-Boot ubi read/write of the prev/live volumes" sh -c "[ \"\$(fw_printenv -c $GR/fw_env.config -n pat_rd_r)\" = 'ubi read \${pat_ra} rootfs_prev \${pat_rsz}' ] && [ \"\$(fw_printenv -c $GR/fw_env.config -n pat_wr_k)\" = 'ubi write \${pat_ka} kernel \${pat_ksz}' ]"
  t "a revert that fails in the bootloader is marked revert-failed (both callers), never retried in a reset loop" sh -c "fw_printenv -c $GR/fw_env.config -n pat_boot | grep 'then run pat_revert; elif' >/dev/null && fw_printenv -c $GR/fw_env.config -n pat_trial | grep 'else setenv pat_state revert; run pat_save; run pat_revert; fi' >/dev/null && [ \"\$(fw_printenv -c $GR/fw_env.config -n pat_failed)\" = 'if test \"\${pat_state}\" = trial; then reset; fi' ]"
  t "watchdog: 30 s x 32768 Hz ticks, APCS WDT registers" sh -c "[ \"\$(fw_printenv -c $GR/fw_env.config -n pat_wdt_ticks)\" = 0xf0000 ] && fw_printenv -c $GR/fw_env.config -n pat_wdt | grep 'mw.l 0xb017008 1' >/dev/null"
  t "no bootloader watchdog on an ordinary boot: only the trial boot arms it (userspace arms it after sshd+hostapd)" sh -c "! fw_printenv -c $GR/fw_env.config | grep -E 'pat_idle|open_timeout' >/dev/null"
  t "the bootloader script is version 1 (unchanged from main: no rewrite of the bootloader script)" sh -c "[ \"\$(fw_printenv -c $GR/fw_env.config -n pat_ver)\" = 1 ]"
  cp $W/env.img $W/env.before; t "env-install again: nothing written (NAND wear)" env $GE sh "$G" env-install
  t "env-install is idempotent" cmp -s $W/env.img $W/env.before
  printf 'GUARD_WATCHDOG=0\nGUARD_ATTEMPTS=3\n' > $GC/boot-guard.conf
  t "a setting change rewrites the script (watchdog off: no kernel args, pat_wdt=true)" sh -c "env $GE sh '$G' env-install && [ \"\$(fw_printenv -c $GR/fw_env.config -n pat_wdt)\" = true ] && ! fw_printenv -c $GR/fw_env.config -n pat_trial | grep handle_boot >/dev/null"
  printf 'PREV_KSZ=5242880\nPREV_RSZ=16998400\n' > $GR/prev-sizes
  t "arm: trial with 3 boots, sizes in hex, previous build recorded" sh -c "env $GE sh '$G' arm host-new && [ \"\$(fw_printenv -c $GR/fw_env.config -n pat_state)\" = trial ] && [ \"\$(fw_printenv -c $GR/fw_env.config -n pat_left)\" = 3 ] && [ \"\$(fw_printenv -c $GR/fw_env.config -n pat_rsz)\" = 0x1036000 ] && [ \"\$(fw_printenv -c $GR/fw_env.config -n pat_prev)\" = host-old ]"
  tn_msg "can-arm refuses while a trial runs" "still running" env $GE sh "$G" can-arm /dev/null /dev/null
  t "ok: confirm clears the trial and logs the event" sh -c "env $GE sh '$G' ok >/dev/null 2>&1; [ \"\$(fw_printenv -c $GR/fw_env.config -n pat_state)\" = ok ] && grep -q '|confirmed|' $W/gdata/boot-guard/events"
  # Rustinion check (poll_ok based: the first check-in of a boot is stamped before the NTP clock step)
  RD=$W/rustd; mkdir -p $RD; cp /bin/sleep $RD/rustinion; ( $RD/rustinion 300 & echo $! > $W/rust.pid ) >/dev/null 2>&1; : > $RD/heartbeat.json
  rc() { env $GE GUARD_RUSTINION_DIR=$RD GUARD_CHECKS=rustinion sh "$G" check "$@"; }
  now=$(date +%s)
  printf '{"alive":%s,"checkin_ok":%s,"poll_ok":%s}' $now $((now - 4000)) $((now - 20)) > $RD/heartbeat.json
  t "rustinion check: a recent poll_ok passes even when checkin_ok is old (clock-step false negative)" rc
  printf '{"alive":%s,"checkin_ok":%s,"poll_ok":%s}' $now $now $((now - 4000)) > $RD/heartbeat.json
  tn_msg "rustinion check: a stale poll_ok fails" "not reached the server" rc
  kill "$(cat $W/rust.pid)" 2>/dev/null; sleep 0.2
  if pgrep -x rustinion >/dev/null 2>&1; then sk "rustinion check: agent not running (a real rustinion process runs on this host)"; else tn_msg "rustinion check: agent not running fails" "not running" rc; fi
  printf 'GUARD_RUSTINION=off\n' >> $GC/boot-guard.conf; t "rustinion check can be switched off" rc; sed -i '/GUARD_RUSTINION=off/d' $GC/boot-guard.conf
  t "status --json is valid JSON" sh -c "env $GE sh '$G' status --json | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d[\"state\"]==\"ok\" and d[\"installed\"] and d[\"settings\"][\"attempts\"]==3, d'"
  t "env-remove restores the stock bootcmd and drops every pat_ variable" sh -c "env $GE sh '$G' env-remove && [ \"\$(fw_printenv -c $GR/fw_env.config -n bootcmd)\" = 'bootipq; ping 192.168.1.2; run lfq; bootipq; httpd 192.168.1.1; reset' ] && ! fw_printenv -c $GR/fw_env.config | grep '^pat_' >/dev/null"
  head -c 262144 /dev/zero > $W/env.img; cp $W/env.img $W/env.before
  tn_msg "an environment with a bad CRC is never written (tools' default env would replace the board's)" "not readable" env $GE sh "$G" env-install
  t "... and the bad-CRC environment is untouched" cmp -s $W/env.img $W/env.before
  printf 'bootcmd=run custom_boot\n' > $W/env2.txt; mkenvimage -s 0x40000 -o $W/env.img $W/env2.txt; cp $W/env.img $W/env.before
  tn_msg "a bootcmd that is not the stock one is left alone" "not the stock one" env $GE sh "$G" env-install
  t "... and the environment is untouched" cmp -s $W/env.img $W/env.before
else sk "boot rollback environment cases (no mkenvimage/fw_printenv: u-boot-tools)"; fi

# 802.11r guarded enable (ap-ft, docs 12.6): census, FT on for ONE network, revert when a device cannot rejoin
F=$W/apft; mkdir -p $F/ctrl $F/st
for b in wl5-p wl24-p wl5-h; do : > $F/ctrl/$b; done   # stand-ins for hostapd's control sockets
cat > $F/cli <<'FAKE'
#!/bin/sh
# fake hostapd_cli: -p DIR -i IF all_sta -> the stations listed in $F/sta-IF (one MAC per line, all authorized)
while [ $# -gt 0 ]; do case $1 in -i) i=$2; shift 2;; -p) shift 2;; *) shift;; esac; done
f=$(dirname "$0")/sta-$i; [ -f "$f" ] || exit 0
while read -r m; do echo "$m"; echo "flags=[AUTH][ASSOC][AUTHORIZED]"; done < "$f"
FAKE
chmod +x $F/cli
apft_env() { cat > $F/ap.env <<'APENV'
# unit
AP_SSIDS="p h"
SSID_p='Plat 9 3/4' KEY_p=secretpw1 SEC_p=wpa2
SSID_h=Hogs KEY_h=secretpw2
AP_NAMES="aa:aa:aa:aa:aa:02=Doorbell"
APENV
}
apft() { AP_ENV=$F/ap.env AP_CTRL=$F/ctrl AP_CLI=$F/cli AP_FT_STATE=$F/st AP_FT_LOG=$F/log AP_FT_POLL=0 AP_FT_RESTART="echo restart >> $F/restarts" sh "$O/usr/libexec/patronus/ap-ft" "$@"; }
apft_env; : > $F/log; : > $F/restarts; echo aa:aa:aa:aa:aa:01 > $F/sta-wl5-p; echo aa:aa:aa:aa:aa:02 > $F/sta-wl24-p; rm -f $F/sta-wl5-h
if AP_FT_WAIT=5 apft enable h > $F/out1 2>&1 && grep -q '^FT_h=1$' $F/ap.env && grep -q "^SSID_p='Plat 9 3/4' KEY_p=secretpw1 SEC_p=wpa2$" $F/ap.env \
   && ! grep -q 'FT_p' $F/ap.env && [ "$(wc -l < $F/restarts)" = 1 ]; then ok "ap-ft: every census device back -> FT kept on that network only, other lines untouched, one restart"
else no "ap-ft enable (all back)"; cat $F/out1 $F/ap.env; fi
# a device that authenticates but never associates -> reverted at once (grace 0), reported by MAC and name
apft_env; cp $F/ap.env $F/ap.env.orig; : > $F/restarts; : > $F/log; echo aa:aa:aa:aa:aa:01 > $F/sta-wl5-p; rm -f $F/sta-wl24-p
# the authentication line arrives AFTER the change (appended by the restart hook)
printf 'Dec  1 00:00:01 ax1800 daemon.info hostapd: wl5-h: STA aa:aa:aa:aa:aa:02 IEEE 802.11: authenticated\n' > $F/log.full
if AP_FT_GRACE=0 AP_FT_WAIT=5 AP_ENV=$F/ap.env AP_CTRL=$F/ctrl AP_CLI=$F/cli AP_FT_STATE=$F/st AP_FT_LOG=$F/log AP_FT_POLL=0 \
     AP_FT_RESTART="echo restart >> $F/restarts; cat $F/log.full >> $F/log" sh "$O/usr/libexec/patronus/ap-ft" enable h > $F/out2 2>&1; then no "ap-ft: kept FT although a device could not join"; cat $F/out2
elif cmp -s $F/ap.env $F/ap.env.orig && grep -q 'aa:aa:aa:aa:aa:02 (Doorbell)' $F/st/last && [ "$(wc -l < $F/restarts)" = 2 ]; then ok "ap-ft: a device that authenticates but does not associate -> ap.env restored, radios restarted, device reported by name"
else no "ap-ft revert on auth-without-association"; cat $F/out2 $F/st/last; diff $F/ap.env.orig $F/ap.env; fi
# a census device not back anywhere (peer command given) -> reverted after the wait
apft_env; cp $F/ap.env $F/ap.env.orig; : > $F/restarts; : > $F/log; echo aa:aa:aa:aa:aa:01 > $F/sta-wl5-p
if AP_FT_WAIT=0 AP_FT_PEER_CMD="echo aa:aa:aa:aa:aa:09" AP_FT_RESTART="echo restart >> $F/restarts; echo aa:aa:aa:aa:aa:01 > $F/sta-wl5-p" \
     AP_ENV=$F/ap.env AP_CTRL=$F/ctrl AP_CLI=$F/cli AP_FT_STATE=$F/st AP_FT_LOG=$F/log AP_FT_POLL=0 sh "$O/usr/libexec/patronus/ap-ft" enable h > $F/out3 2>&1; then
  # the peer still lists :09, so it is back: kept
  grep -q '^FT_h=1$' $F/ap.env && ok "ap-ft: a census device on the other unit (AP_FT_PEER_CMD) counts as back" || { no "ap-ft peer census"; cat $F/out3; }
else no "ap-ft: reverted although every census device was back (here or on the peer)"; cat $F/out3; fi
apft_env; cp $F/ap.env $F/ap.env.orig; : > $F/restarts; echo aa:aa:aa:aa:aa:01 > $F/sta-wl5-p; echo aa:aa:aa:aa:aa:03 > $F/sta-wl24-p
if AP_FT_WAIT=0 AP_FT_PEER_CMD="true" AP_FT_RESTART="echo restart >> $F/restarts; rm -f $F/sta-wl24-p" \
     AP_ENV=$F/ap.env AP_CTRL=$F/ctrl AP_CLI=$F/cli AP_FT_STATE=$F/st AP_FT_LOG=$F/log AP_FT_POLL=0 sh "$O/usr/libexec/patronus/ap-ft" enable h > $F/out4 2>&1; then
  no "ap-ft: kept FT although a census device never came back"; cat $F/out4
else cmp -s $F/ap.env $F/ap.env.orig && grep -q 'not back.*aa:aa:aa:aa:aa:03' $F/st/last && ok "ap-ft: a census device not back on any unit -> reverted and reported" || { no "ap-ft revert on missing device"; cat $F/out4 $F/st/last; }; fi
apft_env; printf 'SEC_h=wpa3\n' >> $F/ap.env; apft enable h > $F/out5 2>&1; [ $? = 2 ] && ! grep -q FT_h $F/ap.env && ok "ap-ft: refuses a WPA3-only network" || { no "ap-ft wpa3"; cat $F/out5; }
apft_env; echo 'FT_h=1' >> $F/ap.env; : > $F/restarts; apft disable h > /dev/null 2>&1; ! grep -q FT_h $F/ap.env && [ "$(wc -l < $F/restarts)" = 1 ] && ok "ap-ft disable: FT_<id> removed, radios restarted" || no "ap-ft disable"

# 4. package-managed accounts (shared with the Slate)
if out=$(sh "$D/../../embedded-common/tests/accounts-sync.sh" 2>&1); then ok "accounts-sync: $(echo "$out" | tail -1)"; else no "accounts-sync tests"; echo "$out" | grep FAIL | sed 's/^/    /'; fi

# 5a. the updater (shared with the Slate): pick vectors shared with the Rust tests, publisher, signatures, install, recovery
if out=$(sh "$D/../../embedded-common/tests/update-test.sh" 2>&1); then ok "updater: $(echo "$out" | tail -1)"; else no "updater tests"; echo "$out" | grep "^FAIL" | sed 's/^/    /'; fi
if out=$(sh "$D/../../embedded-common/tests/pkg-test.sh" 2>&1); then ok "package updater: $(echo "$out" | tail -1)"; else no "package updater tests"; echo "$out" | grep "^FAIL" | sed 's/^/    /'; fi
# 5. health supervisor (shared with the Slate)
if out=$(sh "$D/../../embedded-common/tests/health-test.sh" 2>&1); then ok "health supervisor: $(echo "$out" | tail -1)"; else no "health supervisor tests"; echo "$out" | grep FAIL | sed 's/^/    /'; fi
if out=$(sh "$D/../../embedded-common/tests/motd-test.sh" 2>&1); then ok "login message: $(echo "$out" | tail -1)"; else no "login message tests"; echo "$out" | grep -v ^PASS | sed "s/^/    /"; fi

if out=$(bash "$D/../../embedded-common/tests/rustinion-agent-test.sh" 2>&1); then ok "rustinion agent bootstrap: $(echo "$out" | tail -1)"; else no "rustinion agent bootstrap tests"; echo "$out" | grep FAIL | sed 's/^/    /'; fi

# address back to DHCP with a real bridge: no self-made address announced while DHCP is asked (needs root + netns; a runner without them skips)
if [ "$(id -u)" = 0 ] && ip netns add rtg-run-probe 2>/dev/null; then ip netns del rtg-run-probe
  if QUICK=1 DELAYS="3 never" sh "$D/tests/addr-dhcp-netns.sh" >"$W/out" 2>&1; then ok "ap-addr back to DHCP (netns): $(tail -1 "$W/out")"; else no "ap-addr back to DHCP (netns)"; sed 's/^/    /' "$W/out"; fi
else sk "ap-addr back to DHCP (netns): needs root and network namespaces (run tests/addr-dhcp-netns.sh as root)"; fi

echo "ax1800 tooling tests: $pass passed, $failn failed, $skip skipped"
[ "$failn" = 0 ]
