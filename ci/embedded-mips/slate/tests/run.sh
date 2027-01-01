#!/bin/sh
# Host tests for the GL-AR750S image tooling (no router, no root): run as `sh ci/embedded-mips/slate/tests/run.sh`.
# - every shell script parses (sh -n / bash -n), t_slate.py compiles
# - check-rootfs.sh accepts a good root and rejects the three mistakes that cost a real flash
# - patronus-flash root / rollback / openwrt / factory-reset against a fake UBI (fake-ubi/ = ubinfo, ubimkvol, ...)
# - patronus-guard: operator-confirmed boot stays, unconfirmed boot reverts (flash openwrt + reboot), unattended mode
set -u
D=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/slate-tests.XXXX"); trap 'rm -rf "$W"' EXIT
# corrupt ONE byte of FILE at OFFSET by flipping it (byte XOR 0xff), never by writing a constant: a constant can equal the byte that is already there
# (1 in 256 for a random payload), the file then stays valid and the refusal the test expects never happens. Fails the test if the file did not change.
flipbyte() { # FILE OFFSET
  _o=$(dd if="$1" bs=1 skip="$2" count=1 2>/dev/null | od -An -tu1 | tr -d ' \n'); _c="$1.flip-orig"; cp "$1" "$_c"
  printf "$(printf '\\%03o' $((_o ^ 255)))" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
  if cmp -s "$_c" "$1"; then rm -f "$_c"; echo "flipbyte: $1 did not change at $2" >&2; exit 1; fi; rm -f "$_c"
}

pass=0; failn=0
ok() { echo "PASS: $*"; pass=$((pass+1)); }
no() { echo "FAIL: $*"; failn=$((failn+1)); }
t() { name=$1; shift; if "$@" >"$W/out" 2>&1; then ok "$name"; else no "$name"; sed 's/^/    /' "$W/out"; fi; }
tn() { name=$1; shift; if "$@" >"$W/out" 2>&1; then no "$name (expected failure)"; sed 's/^/    /' "$W/out"; else ok "$name"; fi; }
# tn_msg NAME PATTERN cmd...: must fail AND say why
tn_msg() { name=$1; pat=$2; shift 2; if "$@" >"$W/out" 2>&1; then no "$name (expected failure)"; sed 's/^/    /' "$W/out";
  elif grep -q "$pat" "$W/out"; then ok "$name"; else no "$name (failed without '$pat')"; sed 's/^/    /' "$W/out"; fi; }

# 1. syntax
for f in "$D"/*.sh "$D"/overlay/usr/libexec/patronus/* "$D"/overlay/usr/sbin/* "$D"/overlay/etc/patronus/board.sh "$D"/tests/fake-ubi/*; do
  case "$(head -1 "$f")" in *bash*) t "bash -n ${f#$D/}" bash -n "$f";; *) t "sh -n ${f#$D/}" sh -n "$f";; esac
done
# OpenRC scripts: openrc-run syntax is sh plus depend/start functions
for f in "$D"/overlay-openrc/etc/init.d/*; do t "sh -n ${f#$D/}" sh -n "$f"; t "openrc-run shebang ${f#$D/}" grep -q '^#!/sbin/openrc-run' "$f"; done
# parity: every service of one variant exists in the other (OpenRC script <-> systemd unit)
for p in "patronus-board:patronus-network" "patronus-etph:patronus-etph" "patronus-wifi-follow:patronus-wifi-follow" "patronus-apply:patronus-apply" "patronus-applyd:patronus-applyd" "patronus-web:patronus-web" "dropbear:patronus-dropbear" "patronus-ntpd:patronus-ntpd" "patronus-syslogd:patronus-syslogd" "patronus-klogd:patronus-klogd"; do
  t "parity ${p%%:*} (OpenRC) = ${p#*:}.service (systemd)" sh -c "[ -x '$D/overlay-openrc/etc/init.d/${p%%:*}' ] && [ -L '$D/overlay-systemd/etc/systemd/system/multi-user.target.wants/${p#*:}.service' ]"
done
t "py_compile t_slate.py" python3 -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" "$D/t_slate.py"
t "py_compile qemu-gate.py (the QEMU gate of the lab: ci/embedded-mips/slate/qemu-gate.py)" python3 -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" "$D/qemu-gate.py"
t "bash -n qemu-bundle.sh + tools/make-malta-kmods.sh" sh -c "bash -n '$D/qemu-bundle.sh' && sh -n '$D/tools/make-malta-kmods.sh'"
# the QEMU gate's pins: kernel + kmods tar are sha256-pinned, every kmod package is named
t "kmods-malta.pin: sha256 pins and package list" sh -c ". '$D/kmods-malta.pin'; [ \${#MALTA_KERNEL_SHA256} = 64 ] && [ \${#MALTA_KMOD_TAR_SHA256} = 64 ] && grep -q '^pkg kmod-nft-core' '$D/kmods-malta.pin' && grep -q '^pkg kmod-pcnet32' '$D/kmods-malta.pin'"
# no board radio = no switch/Wi-Fi: board.sh drops FOLLOW (the QEMU gate's off-board mode); NO_BOARD=0 keeps the board path
t "board.sh: NO_BOARD=1 -> nothing to follow" sh -c "NO_BOARD=1; . '$D/overlay/etc/patronus/board.sh' 2>/dev/null; [ -z \"\$FOLLOW\" ] && [ \"\$NO_BOARD\" = 1 ]"
t "board.sh: NO_BOARD=0 keeps the Wi-Fi follow pairs" sh -c "NO_BOARD=0; . '$D/overlay/etc/patronus/board.sh' 2>/dev/null; [ -n \"\$FOLLOW\" ]"

# 1a. no baked-in hostname: early boot takes it from /etc/hostname (owner rule: nothing hard-coded)
t "early boot has no hard-coded hostname" sh -c "! grep -E '(^|[;&|] *)hostname [A-Za-z]' '$D/overlay/usr/libexec/patronus/early' '$D/../../embedded-aarch64/ax1800/overlay/usr/libexec/patronus/early'"

# 1b. wifi-follow: the AP follows the uplink client's channel (stub iw/hostapd)
t "wifi-follow (AP follows the uplink channel)" sh "$D/tests/wifi-follow-test.sh"
# 1c. board settings for the UI (UPLINK5: 5 GHz client off by default, typed, with its reason and live state)
t "board-settings (System > Hardware settings JSON)" sh "$D/tests/board-settings-test.sh"

t "sh -n tests/netns-mgmt-failover.sh (the netns proof runs as root in CI: embedded-router-guards.yml slate-mgmt-failover)" sh -n "$D/tests/netns-mgmt-failover.sh"
t "wifi-follow carries the management-address failover (typed keys in board.sh)" sh -c "grep -q '^mgmt_failover()' '$D/overlay/usr/libexec/patronus/wifi-follow' && grep -q '^MGMT_FAILOVER=' '$D/overlay/etc/patronus/board.sh'"

# 1c. package-managed accounts (shared with the AX1800 tier)
t "accounts-sync (package-managed accounts)" sh "$D/../../embedded-common/tests/accounts-sync.sh"
t "updater (pick vectors shared with Rust, publisher, signatures, install, power cuts, NOR informational)" sh "$D/../../embedded-common/tests/update-test.sh"
t "package updater (gpkg + signed index, two sources, layers, generations, trial, power cuts)" sh "$D/../../embedded-common/tests/pkg-test.sh"
t "health supervisor (restart, snapshot, reboot backoff, loop breaker)" sh "$D/../../embedded-common/tests/health-test.sh"
t "login message / issue generator (live facts, nothing baked, banner text)" sh "$D/../../embedded-common/tests/motd-test.sh"
t "rustinion agent bootstrap (pinned fetch, token enrollment)" bash "$D/../../embedded-common/tests/rustinion-agent-test.sh"

# 2. check-rootfs.sh
mkroot() { r=$W/root-$1; rm -rf "$r"; mkdir -p "$r/usr/share/zoneinfo/Europe"; echo tz > "$r/usr/share/zoneinfo/Europe/Berlin"; mkdir -p "$r/etc/wpa_supplicant" "$r/bin" "$r/sbin" "$r/root/.ssh" "$r/var/lib/misc" "$r/usr/sbin" "$r/usr/share/patronus-recovery" "$r/etc/init.d" "$r/usr/libexec/patronus" "$r/etc/pam.d" "$r/lib/security"
  printf 'network={\n ssid="x"\n psk="y"\n}\n' > "$r/etc/wpa_supplicant/wpa_supplicant.conf"
  printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n' > "$r/etc/passwd"
  echo 'root:$6$salt$hash:1::::::' > "$r/etc/shadow"; ln -s busybox "$r/bin/sh"; : > "$r/bin/busybox"; chmod +x "$r/bin/busybox"
  : > "$r/usr/sbin/patronus-guard"; : > "$r/usr/sbin/patronus-flash"; : > "$r/usr/sbin/patronus-init"; : > "$r/usr/libexec/patronus/early"
  : > "$r/etc/pam.d/patronus"; : > "$r/lib/security/pam_unix.so"; : > "$r/usr/libexec/patronus/accounts-sync"; chmod +x "$r/usr/libexec/patronus/accounts-sync"; ln -s /usr/sbin/patronus-init "$r/sbin/init"; echo INIT=openrc > "$r/etc/patronus-init"
  for b in openrc-init openrc-run supervise-daemon; do : > "$r/sbin/$b"; chmod +x "$r/sbin/$b"; done; printf '#!/bin/sh\nexec /sbin/openrc-shutdown -r now\n' > "$r/sbin/reboot"; chmod +x "$r/sbin/reboot"
  for s in patronus-board patronus-apply patronus-applyd patronus-web dropbear dnsmasq patronus-dhcpc; do : > "$r/etc/init.d/$s"; chmod +x "$r/etc/init.d/$s"; done
  echo "http 80/tcp" > "$r/etc/services"
  # ETPhoneHome (baked into every image): ELF binary + runner + the OpenRC service enabled in the default runlevel
  printf '\177ELF' > "$r/usr/sbin/etphonehome"; chmod +x "$r/usr/sbin/etphonehome"; : > "$r/usr/libexec/patronus/etph-run"; chmod +x "$r/usr/libexec/patronus/etph-run"
  echo 'RADIO_WATCH=' > "$r/usr/libexec/patronus/wifi-follow"; : > "$r/usr/libexec/patronus/board-settings"; chmod +x "$r/usr/libexec/patronus/wifi-follow" "$r/usr/libexec/patronus/board-settings"
  : > "$r/etc/init.d/patronus-etph"; chmod +x "$r/etc/init.d/patronus-etph"; mkdir -p "$r/etc/runlevels/default"; ln -s /etc/init.d/patronus-etph "$r/etc/runlevels/default/patronus-etph"
  for b in usr/sbin/wpa_supplicant usr/sbin/dropbearmulti usr/sbin/hostapd usr/sbin/dnsmasq sbin/nft; do : > "$r/$b"; chmod +x "$r/$b"; done; ln -s dropbearmulti "$r/usr/sbin/dropbear"
  # release signature tooling: gpgv, the keyring, the checker and the applets it needs
  mkdir -p "$r/usr/share/openpgp-keys" "$r/usr/bin"; : > "$r/usr/bin/gpgv"; chmod +x "$r/usr/bin/gpgv"; echo key > "$r/usr/share/openpgp-keys/errantsolutions.gpg"
  cp "$D/overlay/usr/libexec/patronus/fwcheck.sh" "$r/usr/libexec/patronus/"; for b in xxd base64 sha256sum tar; do ln -sf /bin/busybox "$r/bin/$b"; done
  sh "$D/../../embedded-common/install-boot-logs" "$r" openrc
  sh "$D/../../embedded-common/install-health" "$r" openrc; sh "$D/../../embedded-common/install-update" "$r" openrc ; sh "$D/../../embedded-common/install-pkg" "$r" ar750s mips-unknown-linux-musl mips-ar750s
  sh "$D/../../embedded-common/install-motd" "$r" openrc; cp "$D/overlay-openrc/etc/init.d/dropbear" "$r/etc/init.d/dropbear"
  sh "$D/../../embedded-common/install-rustinion" "$r" openrc
  printf 'hsqs....' > "$r/usr/share/patronus-recovery/openwrt-root.squashfs"; echo "$r"; }
t "check-rootfs: good root" "$D/check-rootfs.sh" "$(mkroot good)"
r=$(mkroot logsoff); rm "$r/etc/runlevels/default/patronus-boot-logs"
tn_msg "check-rootfs: rejects volatile-only system logs" "persistent boot logs are not enabled" "$D/check-rootfs.sh" "$r"
r=$(mkroot nohealth); rm "$r/etc/runlevels/default/patronus-health"
tn_msg "check-rootfs: rejects an image without the health supervisor" "health supervisor is not enabled" "$D/check-rootfs.sh" "$r"
r=$(mkroot nozi); rm -rf "$r/usr/share/zoneinfo"
tn_msg "check-rootfs: rejects a root without the zoneinfo database (the time zone setting would be refused)" "zoneinfo" "$D/check-rootfs.sh" "$r"
t "check-rootfs: a root without zoneinfo is accepted with ZONEINFO=0" env ZONEINFO=0 "$D/check-rootfs.sh" "$r"
r=$(mkroot upd); sed -i '1i update_config=1' "$r/etc/wpa_supplicant/wpa_supplicant.conf"
tn "check-rootfs: rejects update_config (p1)" "$D/check-rootfs.sh" "$r"
r=$(mkroot bash); sed -i 's#^root:.*#root:!:0:0:root:/root:/bin/bash#' "$r/etc/passwd"
tn "check-rootfs: rejects root:! with a missing /bin/bash (p2)" "$D/check-rootfs.sh" "$r"
r=$(mkroot nogpgv); rm "$r/usr/bin/gpgv"
tn_msg "check-rootfs: rejects an image without gpgv (no release signature check)" "gpgv missing" "$D/check-rootfs.sh" "$r"
r=$(mkroot norgpgv); rm "$r/usr/bin/gpgv"
mkdir -p "$r/etc/patronus"; : > "$r/etc/patronus/nor-only"
cp "$D/overlay/usr/libexec/patronus/mount-nor-data" "$r/usr/libexec/patronus/"
t "check-rootfs: the NOR tier (NOR_PROFILE=1) is accepted without gpgv (it does not fit the 16 MiB budget; patronus-flash refuses there, fail closed)" env NOR_PROFILE=1 "$D/check-rootfs.sh" "$r"
r=$(mkroot nokeyring); rm "$r/usr/share/openpgp-keys/errantsolutions.gpg"
tn_msg "check-rootfs: rejects an image without the release keyring" "release keyring" "$D/check-rootfs.sh" "$r"
r=$(mkroot nofwcheck); rm "$r/usr/libexec/patronus/fwcheck.sh"
tn_msg "check-rootfs: rejects an image without fwcheck.sh" "fwcheck.sh" "$D/check-rootfs.sh" "$r"
r=$(mkroot noxxd); rm "$r/bin/xxd"
tn_msg "check-rootfs: rejects an image whose busybox lacks an applet the image check needs" "needs xxd" "$D/check-rootfs.sh" "$r"
r=$(mkroot nowpa); rm "$r/usr/sbin/wpa_supplicant"
tn_msg "check-rootfs: rejects an image without wpa_supplicant (no uplink)" "no network" "$D/check-rootfs.sh" "$r"
r=$(mkroot nodb); rm "$r/usr/sbin/dropbearmulti"
tn_msg "check-rootfs: rejects an image without dropbear (no ssh)" "no network" "$D/check-rootfs.sh" "$r"
# 5 GHz driver/firmware (wifi5.pin): ath10k without firmware, and an upstream-driver root without firmware-5.bin, are refused
r=$(mkroot a10k); mkdir -p "$r/lib/modules/6.12.112" "$r/lib/firmware/ath10k/QCA9887/hw1.0"; : > "$r/lib/modules/6.12.112/ath10k_core.ko"; echo x > "$r/lib/modules/6.12.112/modules.dep"
tn_msg "check-rootfs: ath10k without QCA9887 firmware refused" "without any QCA9887" "$D/check-rootfs.sh" "$r"
: > "$r/lib/firmware/ath10k/QCA9887/hw1.0/firmware-2.bin"; echo WIFI5_DRIVER=upstream > "$r/etc/patronus-release"
tn_msg "check-rootfs: WIFI5_DRIVER=upstream root with only the ct firmware refused" "no QCA9887 firmware-5.bin" "$D/check-rootfs.sh" "$r"
: > "$r/lib/firmware/ath10k/QCA9887/hw1.0/firmware-5.bin"
t "check-rootfs: upstream ath10k root with firmware-5.bin accepted" "$D/check-rootfs.sh" "$r"
t "wifi5.pin: upstream driver default, tar pinned by sha256" sh -c "grep -qx 'WIFI5_DRIVER=upstream' '$D/wifi5.pin' && grep -qE '^WIFI5_TAR_SHA256=[0-9a-f]{64}$' '$D/wifi5.pin'"
t "assemble.sh records WIFI5_DRIVER in /etc/patronus-release" grep -q '^WIFI5_DRIVER=\$WIFI5_DRIVER$' "$D/assemble.sh"
r=$(mkroot openap); mkdir -p "$r/etc/hostapd"; printf 'interface=wl5-ap\nssid=Open\nauth_algs=1\n' > "$r/etc/hostapd/ap5.conf"
tn_msg "check-rootfs: rejects an open AP template" "open AP" "$D/check-rootfs.sh" "$r"
t "check-rootfs: open AP accepted only with ALLOW_OPEN_AP=1" env ALLOW_OPEN_AP=1 "$D/check-rootfs.sh" "$r"
printf 'wpa=2\nwpa_key_mgmt=WPA-PSK\nwpa_passphrase=example-passphrase\n' >> "$r/etc/hostapd/ap5.conf"
t "check-rootfs: WPA2 AP template accepted" "$D/check-rootfs.sh" "$r"
r=$(mkroot noguard); rm "$r/usr/sbin/patronus-guard"
tn "check-rootfs: rejects an image without the guard" "$D/check-rootfs.sh" "$r"
r=$(mkroot rec); printf 'XXXX' > "$r/usr/share/patronus-recovery/openwrt-root.squashfs"
tn "check-rootfs: rejects a recovery root that is not a squashfs" "$D/check-rootfs.sh" "$r"
r=$(mkroot bbinit); echo INIT=busybox > "$r/etc/patronus-init"
tn "check-rootfs: rejects busybox init (not a variant: OpenRC or systemd)" "$D/check-rootfs.sh" "$r"
r=$(mkroot bbreboot); ln -sf /bin/busybox "$r/sbin/reboot"
tn "check-rootfs: rejects busybox reboot on OpenRC (SIGTERM = openrc-init halts)" "$D/check-rootfs.sh" "$r"
r=$(mkroot nodhcpc); rm "$r/etc/init.d/patronus-dhcpc"
tn "check-rootfs: rejects an OpenRC image without patronus-dhcpc (the WAN lease)" "$D/check-rootfs.sh" "$r"
r=$(mkroot noetph); rm "$r/usr/sbin/etphonehome"
tn "check-rootfs: rejects an image without the ETPhoneHome binary" "$D/check-rootfs.sh" "$r"
r=$(mkroot etphtext); printf '#!/bin/sh\n' > "$r/usr/sbin/etphonehome"
tn "check-rootfs: rejects an ETPhoneHome that is not an ELF" "$D/check-rootfs.sh" "$r"
r=$(mkroot noetphsvc); rm "$r/etc/init.d/patronus-etph"
tn "check-rootfs: rejects an OpenRC image without the ETPhoneHome service" "$D/check-rootfs.sh" "$r"
r=$(mkroot etphoff); rm "$r/etc/runlevels/default/patronus-etph"
tn "check-rootfs: rejects an OpenRC image where ETPhoneHome is not enabled on boot" "$D/check-rootfs.sh" "$r"
r=$(mkroot etphsd); rm -rf "$r/etc/runlevels"; echo INIT=systemd > "$r/etc/patronus-init"; mkdir -p "$r/usr/lib/systemd" "$r/etc/systemd/system/multi-user.target.wants"
: > "$r/usr/lib/systemd/systemd"; chmod +x "$r/usr/lib/systemd/systemd"; for u in patronus-network patronus-apply patronus-applyd patronus-web patronus-dropbear patronus-etph; do : > "$r/etc/systemd/system/$u.service"; done
ln -s ../patronus-etph.service "$r/etc/systemd/system/multi-user.target.wants/patronus-etph.service"
sh "$D/../../embedded-common/install-boot-logs" "$r" systemd
sh "$D/../../embedded-common/install-health" "$r" systemd; sh "$D/../../embedded-common/install-update" "$r" systemd ; sh "$D/../../embedded-common/install-pkg" "$r" ar750s mips-unknown-linux-musl mips-ar750s
sh "$D/../../embedded-common/install-motd" "$r" systemd; cp "$D/overlay-systemd/etc/systemd/system/patronus-dropbear.service" "$r/etc/systemd/system/patronus-dropbear.service"
sh "$D/../../embedded-common/install-rustinion" "$r" systemd
t "check-rootfs: systemd root with ETPhoneHome enabled (wants link)" "$D/check-rootfs.sh" "$r"
rm "$r/etc/systemd/system/multi-user.target.wants/patronus-etph.service"
tn "check-rootfs: rejects a systemd image where ETPhoneHome is not enabled" "$D/check-rootfs.sh" "$r"
t "etph.pin names the .ipk, a sha256 and a matching URL" sh -c ". '$D/etph.pin'; [ \${#ETPH_SHA256} = 64 ] && case \$ETPH_URL in */\$ETPH_IPK) true;; *) false;; esac && grep -q \$ETPH_VERSION-r1 /dev/stdin <<X
\$ETPH_IPK
X"

# 2b. NOR budget arithmetic (16000 KiB firmware: kernel + root + 1024 KiB settings + 256 KiB margin, 64 KiB blocks)
truncate -s $((3008 * 1024)) "$W/kern"; truncate -s $((11520 * 1024 - 5)) "$W/root-fit"; truncate -s $((11776 * 1024 + 1)) "$W/root-over"
t "nor-budget: kernel 3008 + root 11520 KiB fits (448 KiB free)" sh "$D/nor-budget.sh" "$W/root-fit" "$W/kern"
tn "nor-budget: root 11840 KiB (rounded up to the erase block) is over" sh "$D/nor-budget.sh" "$W/root-over" "$W/kern"
tn "nor-budget: usage error without files" sh "$D/nor-budget.sh"

# 3. patronus-flash on a fake UBI
export FAKE_UBI=$W/ubi; mkdir -p "$FAKE_UBI" "$W/bin" "$W/data" "$W/rec"
for n in ubinfo ubimkvol ubirmvol ubirename ubiupdatevol mount umount logger; do ln -sf "$D/tests/fake-ubi/ubi" "$W/bin/$n"; done
export PATRONUS_LIB=$D/overlay/usr/libexec/patronus
export PATH="$W/bin:$PATH" PATRONUS_UBI=$FAKE_UBI/ubi0 PATRONUS_FLASH_TMP=$W PATRONUS_DATA=$W/data PATRONUS_RECOVERY=$W/rec
F=$D/overlay/usr/sbin/patronus-flash
vol() { cat "$FAKE_UBI/by-name/$1" 2>/dev/null; }
# release signing for the tests: a throwaway key (the keyring the "box" trusts) and a second, foreign one; the images are real signed
# sysupgrade tars made the way assemble.sh makes them (fwmeta.py --sig), the running image's release file names the board
export GNUPGHOME=$W/gk; mkdir -p "$GNUPGHOME" "$W/gk2" "$W/gk3"; chmod 700 "$GNUPGHOME" "$W/gk2" "$W/gk3"
BRD=glinet,gl-ar750s-nor-nand; SUD=sysupgrade-glinet_gl-ar750s-nor-nand
gpgq() { h=$1; shift; gpg --homedir "$h" --batch --quiet --pinentry-mode loopback --passphrase '' "$@"; }
gpgq "$W/gk" --quick-gen-key 'slate-test-release <t@example.test>' ed25519 sign never 2>/dev/null; gpgq "$W/gk" --export > "$W/keyring.gpg"
gpgq "$W/gk2" --quick-gen-key 'slate-test-foreign <f@example.test>' ed25519 sign never 2>/dev/null
printf 'PATRONUS_TIER=embedded\nBOARD=%s\nBUILD=running\n' "$BRD" > "$W/running-release"
export FW_KEYRING=$W/keyring.gpg FW_RELEASE=$W/running-release
mkimg() { # <out.tar> <root content> [gnupg home of the signer]
  d=$(mktemp -d "$W/img.XXXX"); u=$d/$SUD; mkdir -p "$u"; printf '\047\005\031\126kernel' > "$u/kernel"; printf '%s' "$2" > "$u/root"; echo CTRL > "$u/CONTROL"
  printf 'PATRONUS_TIER=embedded\nBOARD=%s\nBUILD=%s\n' "$BRD" "$2" > "$u/patronus-release"
  (cd "$u" && sha256sum kernel root patronus-release > patronus.sha256)
  gpgq "${3:-$W/gk}" --detach-sign -o "$d/sig" "$u/patronus.sha256" && tar cf "$1" -C "$d" --sort=name "$SUD" && python3 "$D/fwmeta.py" add "$1" "$BRD" --version "$2" --sig "$d/sig"; r=$?
  rm -rf "$d"; return $r; }
t "test release keyring exported (gpg --export)" test -s "$W/keyring.gpg"
mkimg "$W/b.tar" hsqs-B || no "making the signed test image"
ubimkvol "$PATRONUS_UBI" -N rootfs -s 8 >/dev/null; printf 'hsqs-A' > "$FAKE_UBI/by-name/rootfs"
printf 'hsqs-B' > "$W/b.sq"; printf 'hsqs-OPENWRT' > "$W/rec/openwrt-root.squashfs"; printf 'cfg' > "$W/rec/sysupgrade.tgz"
t "flash root: new root becomes rootfs" sh -c "'$F' root '$W/b.tar' && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-B ]"
t "flash root: old root kept as rootfs_prev" test "$(vol rootfs_prev)" = hsqs-A
tn "flash root: refuses a non-squashfs" "$F" root "$W/rec/sysupgrade.tgz"
# --- release signatures (the GL-AX1800 scheme): only a release-signed Patronus tar is ever flashed
SLV=$W/variants; python3 "$D/tools/sig-variants.py" "$W/b.tar" "$SLV" --foreign "$W/gk2" >/dev/null 2>&1; ls "$SLV"/*.tar >/dev/null 2>&1 || no "sig-variants.py made no images"
t "flash check: a release-signed image says which release key signed it" sh -c "'$F' check '$W/b.tar' 2>&1 | grep 'signature: good, release key' >/dev/null"
t "flash check: a release-signed image is accepted (no write)" sh -c "'$F' check '$W/b.tar' && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-B ]"
tn_msg "flash check: a bare squashfs is refused (only the signed tar carries the metadata)" "no image metadata" "$F" check "$W/b.sq"
tn_msg "flash root: a bare squashfs is refused" "no image metadata" "$F" root "$W/b.sq"
tn_msg "flash check: an UNSIGNED image is refused" "not signed" "$F" check "$SLV/unsigned.tar"
tn_msg "flash check: a TAMPERED image (root changed, patronus.sha256 re-made, signature kept) is refused" "signature check FAILED" "$F" check "$SLV/tampered.tar"
tn_msg "flash check: an image signed by a FOREIGN key (valid signature, not the release key) is refused" "signature check FAILED" "$F" check "$SLV/foreign.tar"
tn_msg "flash check: a modified root with the signed hashes is refused" "does not match the signed" "$F" check "$SLV/rootswap.tar"
tn_msg "flash check: an image for another board is refused" "does not list" "$F" check "$SLV/wrongboard.tar"
tn_msg "flash check: a tar with an extra member is refused" "unexpected tar member" "$F" check "$SLV/extra.tar"
for v in unsigned tampered foreign rootswap wrongboard extra; do
  printf 'hsqs-KEEP' > "$FAKE_UBI/by-name/rootfs"
  tn "flash root: $v image refused" "$F" root "$SLV/$v.tar"
  t "flash root: $v image left the running root and the volumes alone" sh -c "[ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-KEEP ] && [ ! -e $FAKE_UBI/by-name/rootfs_new ]"
done
# a revoked release key: gpgv prints REVKEYSIG followed by a normal VALIDSIG and exits 0 (a gpgv stub replays exactly that: gpg cannot make a
# revocation certificate without a tty), so the tooling must check for REVKEYSIG explicitly
mkdir -p "$W/revbin"; printf '#!/bin/sh\necho "[GNUPG:] REVKEYSIG AAAA test"\necho "[GNUPG:] VALIDSIG AAAA 2026-01-01 1 0 4 0 22 8 00 AAAA"\nexit 0\n' > "$W/revbin/gpgv"; chmod +x "$W/revbin/gpgv"
tn_msg "flash check: an image whose signature gpgv reports as REVKEYSIG (revoked release key) is refused" "REVOKED" env PATH="$W/revbin:$PATH" "$F" check "$W/b.tar"
cat > "$W/bin/reboot" <<EOF
#!/bin/sh
echo restart >> "$W/restarts"
EOF
chmod +x "$W/bin/reboot"; rm -f "$W/restarts"
t "flash sysupgrade <signed tar> --now: installs the root, then restarts" sh -c "'$F' sysupgrade '$W/b.tar' --now >/dev/null && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-B ] && [ -s '$W/restarts' ]"
rm -f "$W/restarts"; t "flash sysupgrade: an unsigned image is refused and nothing restarts" sh -c "! '$F' sysupgrade '$SLV/unsigned.tar' --now && [ ! -e '$W/restarts' ]"
printf 'hsqs-A' > "$FAKE_UBI/by-name/rootfs"; "$F" root "$W/b.tar" >/dev/null 2>&1   # back to the state the next tests expect (B running, A previous)
tn_msg "flash check: no gpgv on the box (the NOR tier) -> every image is refused, never accepted unchecked" "gpgv is missing" env FW_GPGV=/nonexistent/gpgv "$F" check "$W/b.tar"
tn_msg "flash root: no gpgv on the box -> refused, nothing written" "gpgv is missing" env FW_GPGV=/nonexistent/gpgv "$F" root "$W/b.tar"
tn_msg "flash check: no release keyring on the box -> every image is refused" "no release signing key" env FW_KEYRING="$W/none.gpg" "$F" check "$W/b.tar"
t "flash rollback: previous root boots again" sh -c "'$F' rollback && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-A ] && [ \"\$(cat $FAKE_UBI/by-name/rootfs_prev)\" = hsqs-B ]"
t "flash rollback twice: back to B" sh -c "'$F' rollback && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-B ]"
t "flash openwrt: stock root + rootfs_data + config placed" sh -c "'$F' openwrt && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-OPENWRT ] && [ -e $FAKE_UBI/by-name/rootfs_data ] && [ \"\$(cat $W/pf/rd/sysupgrade.tgz)\" = cfg ]"
t "flash openwrt: patronus root kept as rootfs_prev" test "$(vol rootfs_prev)" = hsqs-B
# the unconfirmed-boot count belongs to the root that made it: every root change starts a new count (a stale count of 2
# rolled a fresh install back to the old root on its first boot)
for op in "root $W/b.tar" "rollback" "openwrt"; do echo "2 old-build" > "$W/data/.init-boot-attempts"
  t "flash $op: clears the unconfirmed-boot count" sh -c "'$F' $op >/dev/null && [ ! -e '$W/data/.init-boot-attempts' ]"; done
# patronus-init's counting lines, run against a scratch /data + release file
sed -n '/^b=\$(sed -n/,/^if \[ "\$n" = -1 \]/p' "$D/overlay/usr/sbin/patronus-init" | sed "s#/data/#$W/pi/#g; s#/tmp/kernel-trial#$W/pi/kernel-trial#g; s#/etc/patronus-release#$W/pi/rel#g" > "$W/pi.sh"; mkdir -p "$W/pi"
t "patronus-init: counting lines extracted (ends at the count write)" sh -c "grep -q 'init-boot-attempts' '$W/pi.sh' && ! grep -q 'exec' '$W/pi.sh'"
pi() { echo "BUILD=$1" > "$W/pi/rel"; sh "$W/pi.sh" >/dev/null 2>&1; cat "$W/pi/.init-boot-attempts"; }
t "patronus-init: first boot of a root counts 1" test "$(pi new-a)" = "1 new-a"
t "patronus-init: the same root counts up" test "$(pi new-a)" = "2 new-a"
t "patronus-init: a different root (installed from outside) starts a new count" test "$(pi new-b)" = "1 new-b"
echo 2 > "$W/pi/.init-boot-attempts"; t "patronus-init: an old-format count (no BUILD) starts over" test "$(pi new-b)" = "1 new-b"
touch "$W/pi/kernel-trial"; t "patronus-init: a NOR-kernel trial boot does not count against the root" test "$(pi new-b)" = "1 new-b"; rm -f "$W/pi/kernel-trial"
mkdir -p "$W/sut/sysupgrade-x"; printf 'hsqs-TAR' > "$W/sut/sysupgrade-x/root"; tar cf "$W/su.tar" -C "$W/sut" sysupgrade-x
t "flash openwrt: from a sysupgrade tar" sh -c "'$F' openwrt '$W/su.tar' '' && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-TAR ]"
mkdir -p "$W/cfgt/etc/config"; printf 'wireless' > "$W/cfgt/etc/config/wireless"; tar czf "$W/rec/real.tgz" -C "$W/cfgt" .; printf 'ssh-ed25519 AAAAtest owner\n' > "$W/ak"
t "flash openwrt: the owner's current SSH keys are merged into the recovery config (identity survives the revert)" sh -c "PATRONUS_AUTHKEYS='$W/ak' '$F' openwrt '$W/rec/openwrt-root.squashfs' '$W/rec/real.tgz' && tar xzOf $W/pf/rd/sysupgrade.tgz ./etc/dropbear/authorized_keys | grep AAAAtest >/dev/null && tar xzOf $W/pf/rd/sysupgrade.tgz ./etc/config/wireless | grep wireless >/dev/null"
# after an OpenWrt sysupgrade, rootfs_data holds all free space (p4 -> sd1 on the real unit: ENOSPC, and the old
# flash had already deleted rootfs_prev). Now: rootfs_data goes first and the rollback target survives.
rm -rf "$FAKE_UBI"; mkdir -p "$FAKE_UBI"
for v in rootfs rootfs_prev patronus_data rootfs_data; do ubimkvol "$PATRONUS_UBI" -N $v -s 1 >/dev/null; done
printf 'hsqs-CUR' > "$FAKE_UBI/by-name/rootfs"; printf 'hsqs-PREV' > "$FAKE_UBI/by-name/rootfs_prev"; echo 4 > "$FAKE_UBI/max-vols"
t "flash root on a full UBI: drops rootfs_data, new root in" sh -c "'$F' root '$W/b.tar' && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-B ] && [ ! -e $FAKE_UBI/by-name/rootfs_data ]"
t "flash root on a full UBI: the running root became rootfs_prev" test "$(vol rootfs_prev)" = hsqs-CUR
echo 3 > "$FAKE_UBI/max-vols"
t "flash root with room for only one root: drops rootfs_prev and still installs" sh -c "'$F' root '$W/b.tar' && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-B ]"
echo 2 > "$FAKE_UBI/max-vols"; printf 'hsqs-KEEP' > "$FAKE_UBI/by-name/rootfs"
tn "flash root with no room at all fails" "$F" root "$W/b.tar"
t "...and leaves the running root alone" test "$(vol rootfs)" = hsqs-KEEP
rm -f "$FAKE_UBI/max-vols"
# the way back must not need mtd-utils' ubinfo (an image without mtd-utils could not revert itself): same operations, ubinfo gone, sysfs view only
rm -rf "$FAKE_UBI"; mkdir -p "$FAKE_UBI"; rm -f "$W/bin/ubinfo"; export PATRONUS_UBI_SYS=$FAKE_UBI/sysview
ubimkvol "$PATRONUS_UBI" -N rootfs -s 8 >/dev/null; printf 'hsqs-A' > "$FAKE_UBI/by-name/rootfs"
t "flash root without ubinfo: new root in, old root kept" sh -c "'$F' root '$W/b.tar' && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-B ] && [ \"\$(cat $FAKE_UBI/by-name/rootfs_prev)\" = hsqs-A ]"
t "flash rollback without ubinfo" sh -c "'$F' rollback && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-A ]"
printf 'hsqs-OPENWRT' > "$W/rec/openwrt-root.squashfs"
t "flash openwrt (the guard's revert) without ubinfo" sh -c "'$F' openwrt && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-OPENWRT ]"
unset PATRONUS_UBI_SYS; for n in ubinfo; do ln -sf "$D/tests/fake-ubi/ubi" "$W/bin/$n"; done
# 3a. root <-> NOR kernel coupling (patronus-flash kernel*; nor-kernel stubbed: tests/nor-kernel-test.sh proves nor-kernel itself)
mkdir -p "$W/mods/6.12.112" "$W/mods/6.12.118"; export PATRONUS_MODULES=$W/mods PATRONUS_NOR_KERNEL=$W/bin/nk-stub
cat > "$W/bin/nk-stub" <<EOF
#!/bin/sh
echo "nk \$*" >> "$W/nkcalls"
case "\$1" in kver-of) [ "\$2" = P ] && echo "\$NKP"; [ "\$2" = K ] && echo "\$NKK"; exit 0;; install-p) exit \${NK_IP_RC:-0};; esac
exit 0
EOF
chmod +x "$W/bin/nk-stub"
rm -rf "$FAKE_UBI"; mkdir -p "$FAKE_UBI"; ubimkvol "$PATRONUS_UBI" -N rootfs -s 8 >/dev/null; printf 'hsqs-A' > "$FAKE_UBI/by-name/rootfs"
rm -rf "$W/mods/6.12.118"; t "flash root: records the kernels of the root it replaces" sh -c "NKP=6.12.112 '$F' root '$W/b.tar' >/dev/null && [ \"\$(cat $W/data/.root-prev-kernels)\" = '6.12.112 ' ]"
mkdir -p "$W/mods/6.12.118"; rm -f "$W/nkcalls"
t "flash rollback: previous root has modules for the NOR kernel -> kernel untouched" sh -c "NKP=6.12.112 '$F' rollback >/dev/null && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-A ] && ! grep -q 'nk rollback' '$W/nkcalls'"
echo "6.12.112" > "$W/data/.root-prev-kernels"; rm -f "$W/nkcalls"
t "flash rollback: previous root lacks the NOR kernel's modules -> the kernel goes back too (slot K)" sh -c "NKP=6.12.118 NKK=6.12.112 '$F' rollback >/dev/null && grep -q 'nk rollback' '$W/nkcalls' && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-B ]"
echo "6.12.112" > "$W/data/.root-prev-kernels"; printf 'hsqs-KEEP' > "$FAKE_UBI/by-name/rootfs"; rm -f "$W/nkcalls"
tn_msg "flash rollback: refuses when neither the NOR kernel nor slot K has modules in the previous root" "refusing" sh -c "NKP=6.12.118 NKK=6.12.999 '$F' rollback"
t "...and changes nothing" sh -c "[ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-KEEP ] && ! grep -q 'nk rollback' '$W/nkcalls'"
printf 'K' > "$W/rec/openwrt-kernel.bin"; printf 'hsqs-OPENWRT' > "$W/rec/openwrt-root.squashfs"; rm -f "$W/nkcalls"
t "flash openwrt: puts the recovery root's own kernel back first" sh -c "NKP=6.12.118 '$F' openwrt >/dev/null && grep -q 'nk install-p $W/rec/openwrt-kernel.bin' '$W/nkcalls' && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-OPENWRT ]"
printf 'hsqs-KEEP2' > "$FAKE_UBI/by-name/rootfs"
tn "flash openwrt: kernel write fails -> root not reverted" sh -c "NKP=6.12.118 NK_IP_RC=1 '$F' openwrt"
t "...root unchanged" test "$(vol rootfs)" = hsqs-KEEP2
t "flash kernel: dispatches to nor-kernel install" sh -c "rm -f '$W/nkcalls'; NKP=x '$F' kernel 6.12.118 && grep -q 'nk install 6.12.118' '$W/nkcalls'"
rm -f "$W/rec/openwrt-kernel.bin"; unset PATRONUS_NOR_KERNEL PATRONUS_MODULES
t "flash factory-reset: marker for the early boot" sh -c "'$F' factory-reset && [ -f $W/data/.factory-reset ]"
t "early boot wipes settings on the factory-reset marker" grep -q '\.factory-reset.*rm -rf /data/overlay /data/tls' "$D/overlay/usr/libexec/patronus/early"

# 4. patronus-guard
G=$D/overlay/usr/sbin/patronus-guard
export PATRONUS_GUARD_GRACE=0 PATRONUS_GUARD_RUN=$W/run PATRONUS_GUARD_DATA=$W/gdata PATRONUS_FLASH="$W/bin/rec-flash" PATRONUS_REBOOT="$W/bin/rec-reboot"
printf '#!/bin/sh\necho "flash $*" >> %s/calls\ncase "$1" in rollback-prev) exit ${FAKE_RBPREV_RC:-0};; esac\n' "$W" > "$W/bin/rec-flash"; printf '#!/bin/sh\necho reboot >> %s/calls\n' "$W" > "$W/bin/rec-reboot"
printf '#!/bin/sh\nexit ${FAKE_PING_RC:-1}\n' > "$W/bin/ping"; printf '#!/bin/sh\necho "tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN"\n' > "$W/bin/netstat"
printf '#!/bin/sh\n[ "${FAKE_HEALTH_RC:-0}" = 0 ] || echo "sshd is not listening"\nexit ${FAKE_HEALTH_RC:-0}\n' > "$W/bin/health"
chmod +x "$W/bin/rec-flash" "$W/bin/rec-reboot" "$W/bin/ping" "$W/bin/netstat" "$W/bin/health"
reset_g() { rm -rf "$W/run" "$W/gdata" "$W/calls"; mkdir -p "$W/run" "$W/gdata"; }
export PATRONUS_GUARD_HEALTH="$W/bin/health" PATRONUS_GUARD_HPOLL=1
reset_g; touch "$W/run/patronus-good"
t "guard: operator-confirmed boot stays" sh -c "'$G' arm && [ ! -e $W/calls ] && grep -q 'confirmed by operator' $W/run/patronus-guard.state"
# --- scenario matrix (Ron 2026-12-10: the guard goes to the PREVIOUS Patronus first; a proven image is never judged on the uplink)
reset_g
t "guard S1: fresh flash healthy locally (NO uplink at all) is confirmed and marked proven" sh -c "FAKE_PING_RC=1 '$G' arm && [ ! -e $W/calls ] && [ -f $W/gdata/.guard-proven ] && grep -q 'boot confirmed' $W/run/patronus-guard.state"
reset_g
t "guard S2: fresh flash NOT healthy, previous Patronus root exists -> rollback-prev + reboot, no OpenWrt" sh -c "FAKE_HEALTH_RC=1 FAKE_RBPREV_RC=0 '$G' arm; grep -q 'flash rollback-prev' $W/calls && grep -q reboot $W/calls && ! grep -q 'flash openwrt' $W/calls && grep -q ROLLBACK-PREV $W/run/patronus-guard.state && [ -d $W/gdata/guard-log ] && [ ! -e $W/gdata/.guard-proven ]"
reset_g
t "guard S3: fresh flash NOT healthy, NO previous Patronus root -> stock OpenWrt (last resort) + reboot" sh -c "FAKE_HEALTH_RC=1 FAKE_RBPREV_RC=3 '$G' arm; grep -q 'flash rollback-prev' $W/calls && grep -q 'flash openwrt' $W/calls && grep -q reboot $W/calls && grep -q REVERTING $W/run/patronus-guard.state"
reset_g; touch "$W/gdata/.guard-proven"
t "guard S4: PROVEN image, no uplink (gateway silent), healthy locally -> stays, boot counter cleared" sh -c "FAKE_PING_RC=1 PATRONUS_GUARD_GW=192.0.2.1 '$G' arm && [ ! -e $W/calls ] && [ -f $W/run/patronus-good ] && grep -q 'proven image healthy' $W/run/patronus-guard.state"
reset_g; touch "$W/gdata/.guard-proven"; echo "2 x" > "$W/gdata/.init-boot-attempts"
t "guard S4b: proven + uplink gone for >600 s AND >12 h (grace 700, poll 100: simulated by never pinging) -> still stays, nothing flashed" sh -c "mkdir -p $W/nosleep; printf '#!/bin/sh\nexit 0\n' > $W/nosleep/sleep; chmod +x $W/nosleep/sleep; PATH=$W/nosleep:\$PATH FAKE_PING_RC=1 PATRONUS_GUARD_GRACE=700 PATRONUS_GUARD_HPOLL=100 '$G' arm && [ ! -e $W/calls ] && [ ! -e $W/gdata/.init-boot-attempts ]"
reset_g; touch "$W/gdata/.guard-auto"
t "guard S4c: an older unit proven by .guard-auto is treated as proven (never reverted)" sh -c "FAKE_HEALTH_RC=0 '$G' arm && [ ! -e $W/calls ]"
reset_g; touch "$W/gdata/.guard-proven"
t "guard check (patronus-pkg's health check after a service restart): healthy -> rc 0, not healthy -> rc 1 with the reason" sh -c "'$G' check >/dev/null && ! FAKE_HEALTH_RC=1 '$G' check >/dev/null 2>&1 && [ ! -e $W/calls ]"
t "guard S5: proven image locally unhealthy -> stays (never reverts, init counter owns repeated failures), says why" sh -c "FAKE_HEALTH_RC=1 '$G' arm && [ ! -e $W/calls ] && grep -q PROVEN-UNHEALTHY $W/run/patronus-guard.state"
reset_g; touch "$W/run/kernel-trial"
t "guard: NOR kernel trial healthy -> kernel-commit, root untouched" sh -c "'$G' arm; grep -q 'flash kernel-commit' $W/calls && ! grep -q 'rollback\\|openwrt' $W/calls"
reset_g; touch "$W/run/kernel-trial" "$W/gdata/.guard-proven"
t "guard: NOR kernel trial NOT healthy on a proven root -> kernel-abort + reboot, never a root rollback" sh -c "FAKE_HEALTH_RC=1 '$G' arm; grep -q 'flash kernel-abort' $W/calls && grep -q reboot $W/calls && ! grep -q 'rollback\\|openwrt' $W/calls"
t "guard: the uplink gateway is no longer consulted at all" sh -c "! grep -n 'GUARD_GW\\|ping ' '$G' | grep -v '^[0-9]*:#' | grep . >/dev/null"
# --- init boot counter: previous Patronus first, stock last
INIT=$D/overlay/usr/sbin/patronus-init
t "init: rolls back with rollback-prev first, openwrt only as the fallback" sh -c "grep -q 'patronus-flash rollback-prev .*|| /usr/sbin/patronus-flash openwrt' '$INIT' && ! grep -q 'patronus-flash rollback >' '$INIT'"
t "init: a proven root gets more boot attempts than a fresh one (power flickers are not an image fault)" sh -c "grep -q 'lim=2; .*guard-proven.*lim=4' '$INIT'"

# --- the flash side of the matrix against the fake UBI: markers, rollback-prev, power cuts
FD=$W/data
fresh_ubi() { rm -rf "$FAKE_UBI"; mkdir -p "$FAKE_UBI"; rm -f $FD/.guard-proven $FD/.guard-auto $FD/.root-prev-kind* $FD/.root-prev-proven* $FD/.init-boot-attempts
  ubimkvol "$PATRONUS_UBI" -N rootfs -s 8 >/dev/null; printf 'hsqs-A' > "$FAKE_UBI/by-name/rootfs"; }
fresh_ubi; touch $FD/.guard-proven
t "flash root on a PROVEN unit: proven marker withdrawn (the new image is judged); previous = a Patronus root remembered as proven" sh -c "'$F' root '$W/b.tar' && [ ! -e $FD/.guard-proven ] && [ ! -e $FD/.guard-auto ] && [ \"\$(cat $FD/.root-prev-kind)\" = patronus ] && [ -f $FD/.root-prev-proven ] && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-B ]"
t "flash rollback-prev (the guard's way back): the previous Patronus root boots again and its proven state comes back" sh -c "'$F' rollback-prev && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-A ] && [ -f $FD/.guard-proven ] && [ \"\$(cat $FD/.root-prev-kind)\" = failed ]"
tn_msg "flash rollback-prev twice: the failed root is NOT a way back (nothing changed)" "no previous Patronus root" "$F" rollback-prev
t "...root unchanged after the refusal" sh -c "[ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-A ]"
fresh_ubi; ubimkvol "$PATRONUS_UBI" -N rootfs_prev -s 8 >/dev/null; printf 'hsqs-STOCK' > "$FAKE_UBI/by-name/rootfs_prev"
tn_msg "flash rollback-prev with no recorded Patronus root (first install from OpenWrt): refused, the guard goes to stock" "no previous Patronus root" "$F" rollback-prev
t "...with exit code 3" sh -c "'$F' rollback-prev; [ \$? = 3 ]"
# --- power cut during the flash of a PROVEN unit
fresh_ubi; touch $FD/.guard-proven; reset_g
t "power cut before the write: flash stops, old root + proven state untouched" sh -c "PATRONUS_FLASH_CRASH_AT=before-write '$F' root '$W/b.tar'; [ \$? = 99 ] && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-A ] && [ -f $FD/.guard-proven ]"
fresh_ubi; touch $FD/.guard-proven
t "power cut after the write, before the swap: the OLD root boots (the swap is atomic); judged by local health again, then re-proven" sh -c "PATRONUS_FLASH_CRASH_AT=before-swap '$F' root '$W/b.tar'; [ \$? = 99 ] && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-A ] && [ ! -e $FD/.guard-proven ] && PATRONUS_GUARD_DATA=$FD PATRONUS_GUARD_RUN=$W/run '$G' arm && [ -f $FD/.guard-proven ]"
t "...and that stale pending note never makes rollback-prev claim a Patronus root that is not there" sh -c "PATRONUS_RUNNING_RELEASE=$W/running-release '$F' rollback-prev; [ \$? = 3 ]"
fresh_ubi; touch $FD/.guard-proven
t "power cut right after the swap (markers not finished): the new root boots, judged unproven; rollback-prev still finds the last-good root" sh -c "PATRONUS_FLASH_CRASH_AT=after-swap '$F' root '$W/b.tar'; [ \$? = 99 ] && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-B ] && [ ! -e $FD/.guard-proven ] && printf 'BUILD=hsqs-B\n' > $W/run-rel && PATRONUS_RUNNING_RELEASE=$W/run-rel '$F' rollback-prev && [ \"\$(cat $FAKE_UBI/by-name/rootfs)\" = hsqs-A ] && [ -f $FD/.guard-proven ]"
# --- stock fallback keeps the owner's keys AND the recorded uplink
fresh_ubi; printf 'ssh-ed25519 AAAAowner o\n' > "$W/ak"; mkdir -p "$W/cfg0/etc/config"; echo wireless > "$W/cfg0/etc/config/wireless"; tar czf "$W/rec/cfg0.tgz" -C "$W/cfg0" .
printf 'network={\n ssid="Uplink Net"\n psk="not-a-real-psk"\n}\n' > "$W/wpa.conf"
t "flash openwrt (last resort): recovery config carries the owner ssh keys, the recorded uplink SSID/PSK (0600) and the uci-defaults that applies it" sh -c "PATRONUS_AUTHKEYS='$W/ak' PATRONUS_WPA_CONF='$W/wpa.conf' '$F' openwrt '$W/rec/openwrt-root.squashfs' '$W/rec/cfg0.tgz' >/dev/null && tar xzOf $W/pf/rd/sysupgrade.tgz ./etc/dropbear/authorized_keys | grep AAAAowner >/dev/null && tar xzOf $W/pf/rd/sysupgrade.tgz ./etc/patronus-uplink/ssid | grep 'Uplink Net' >/dev/null && tar xzOf $W/pf/rd/sysupgrade.tgz ./etc/patronus-uplink/psk | grep not-a-real-psk >/dev/null && tar tzvf $W/pf/rd/sysupgrade.tgz | grep -E -- '-rw-------.*patronus-uplink/psk' >/dev/null && tar xzOf $W/pf/rd/sysupgrade.tgz ./etc/config/wireless | grep wireless >/dev/null"
t "flash openwrt: the Patronus root it replaces stays as rootfs_prev, kind patronus (the owner can roll back)" sh -c "[ \"\$(cat $FD/.root-prev-kind)\" = patronus ] && [ \"\$(cat $FAKE_UBI/by-name/rootfs_prev)\" = hsqs-A ]"


# 5. fwtool metadata (sysupgrade -T refuses an image without it)
mkdir -p "$W/fw/sysupgrade-x"; echo k > "$W/fw/sysupgrade-x/kernel"; tar cf "$W/fw.tar" -C "$W/fw" sysupgrade-x
t "fwmeta: add + read back (supported_devices = board)" sh -c "python3 '$D/fwmeta.py' add '$W/fw.tar' glinet,gl-ar750s-nor-nand --version t1 && python3 '$D/fwmeta.py' show '$W/fw.tar' | grep '\"supported_devices\": \[\"glinet,gl-ar750s-nor-nand\"\]' >/dev/null"
tn "fwmeta: refuses to add twice" python3 "$D/fwmeta.py" add "$W/fw.tar" glinet,gl-ar750s-nor-nand
t "fwmeta: the tar is still a valid tar" tar tf "$W/fw.tar"
flipbyte "$W/fw.tar" 10
tn "fwmeta: a corrupted image fails the CRC" python3 "$D/fwmeta.py" show "$W/fw.tar"


# 4b. identity backup / auto-restore + no revert over a missing data volume
I=$D/overlay/usr/libexec/patronus/identity
IR=$W/iroot; ID=$W/idata
reset_i() { rm -rf "$IR" "$ID"; mkdir -p "$IR/etc/hostapd" "$IR/etc/wpa_supplicant" "$IR/root/.ssh" "$ID"
  printf 'ssid=TestNet\nwpa_passphrase=notarealkey\n' > "$IR/etc/hostapd/ap5.conf"; printf 'ssh-ed25519 AAAAfake owner\n' > "$IR/root/.ssh/authorized_keys"
  printf 'network={\n ssid="up"\n psk="notarealkey"\n}\n' > "$IR/etc/wpa_supplicant/wpa_supplicant.conf"; }
ie() { PATRONUS_IDENT_ROOT=$IR PATRONUS_IDENT_DATA=$ID "$I" "$@"; }
reset_i
t "identity: save is atomic and checksummed" sh -c "PATRONUS_IDENT_ROOT=$IR PATRONUS_IDENT_DATA=$ID '$I' save && [ -f $ID/identity/cur/MANIFEST ] && [ -z \"\$(ls -A $ID/identity | grep '^\\.new')\" ]"
rm -f "$IR/etc/hostapd/ap5.conf"; : > "$IR/root/.ssh/authorized_keys"
t "identity: restore puts back a missing hostapd conf and an emptied authorized_keys" sh -c "PATRONUS_IDENT_ROOT=$IR PATRONUS_IDENT_DATA=$ID '$I' restore && grep -q '^ssid=TestNet' $IR/etc/hostapd/ap5.conf && grep -q AAAAfake $IR/root/.ssh/authorized_keys"
: > "$IR/etc/hostapd/ap5.conf"
t "identity: an empty live file never replaces a good backup" sh -c "PATRONUS_IDENT_ROOT=$IR PATRONUS_IDENT_DATA=$ID '$I' save && PATRONUS_IDENT_ROOT=$IR PATRONUS_IDENT_DATA=$ID '$I' restore && grep -q '^ssid=TestNet' $IR/etc/hostapd/ap5.conf"
printf 'corrupt' > "$ID/identity/cur/f/root__.ssh__authorized_keys"; : > "$IR/root/.ssh/authorized_keys"
t "identity: a corrupt current generation falls back to prev" sh -c "PATRONUS_IDENT_ROOT=$IR PATRONUS_IDENT_DATA=$ID '$I' save; PATRONUS_IDENT_ROOT=$IR PATRONUS_IDENT_DATA=$ID '$I' restore; PATRONUS_IDENT_ROOT=$IR PATRONUS_IDENT_DATA=$ID '$I' status >$W/st; grep -q ok $W/st"
t "early boot restores the identity and flags a missing data volume" sh -c "grep -q 'identity restore' '$D/overlay/usr/libexec/patronus/early' && grep -q 'patronus-nodata' '$D/overlay/usr/libexec/patronus/early'"
reset_g; touch "$W/run/patronus-nodata"
t "guard: missing data volume is never reverted (identity stays)" sh -c "'$G' arm && [ ! -e $W/calls ] && grep -q DATA-MISSING $W/run/patronus-guard.state"

# 6. nothing per-unit in the repo copy
t "no unit secrets/addresses in the tooling" sh -c "! grep -rIlE 'wpa_passphrase=[^c]|psk=\"|^STA_MAC=[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}' '$D' --exclude=run.sh --exclude=wifi-follow-test.sh --exclude='*.example'"

echo "slate tooling tests: $pass passed, $failn failed"
[ $failn -eq 0 ]
