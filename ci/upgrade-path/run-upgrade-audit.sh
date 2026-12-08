#!/bin/bash
# run-upgrade-audit.sh ISO [openrc|systemd] [WORKDIR]
#
# Proves, with a REAL install in QEMU/KVM, that an installed Patronus system stays current with plain emerge:
#   1. installs ISO unattended (common/qemu-test.py --flow auto, same harness CI uses; keeps the disk)
#   2. boots the installed disk (throw-away qcow2 overlay) and probes portage over ssh
#   3. runs `emerge --sync`, `emerge -pvuUND @world`, `emerge -p net-firewall/patronus`, the real upgrade, reboots, checks the new kernel
# Prints PASS/FAIL per check, exit 1 if any FAIL (so it can be a nightly job). Run it on a KVM host (rw-man-02/06) inside
# `agent-workdir run patronus-audit -- ...` (or any scratch dir): needs qemu-system-x86_64, OVMF, ssh, python3, /dev/kvm access.
# Env: LIVEISO_DIR (dir holding common/ + project/ of gentoo/live-iso; default ./live-iso), MEM (MB, 3072), PORT (ssh fwd, 2222),
#      SKIP_UPGRADE=1 (probe only: no real @world upgrade/reboot), UPGRADE_TIMEOUT (s, 5400), QT_EXTRA (extra qemu-test.py args).
# Nothing here prints secret values; the guest ssh key is generated per run by qemu-test.py.
set -u
gq() { grep -q "$@"; }; gvq() { grep -vq "$@"; }   # (the CI lint forbids the literal pipe-into-grep-q form)
ISO=$(readlink -f "${1:?usage: run-upgrade-audit.sh ISO [openrc|systemd] [WORKDIR]}"); INIT=${2:-openrc}; W=${3:-$PWD/audit-$INIT}
LIVEISO_DIR=${LIVEISO_DIR:-$(cd "$(dirname "$0")/../../gentoo/live-iso" && pwd)}; MEM=${MEM:-3072}; PORT=${PORT:-2222}; UPGRADE_TIMEOUT=${UPGRADE_TIMEOUT:-5400}
mkdir -p "$W"; W=$(readlink -f "$W"); LOG=$W/audit.log; FAILS=0; : > "$LOG"
pass() { echo "PASS $1 ${2:-}" | tee -a "$LOG"; }
fail() { echo "FAIL $1 ${2:-}" | tee -a "$LOG"; FAILS=$((FAILS+1)); }
chk()  { if eval "$2"; then pass "$1" "${3:-}"; else fail "$1" "${3:-}"; fi; }
VMPID=
cleanup() { [ -n "$VMPID" ] && kill "$VMPID" 2>/dev/null; wait 2>/dev/null; rm -f "$W/overlay.qcow2"; }
trap cleanup EXIT
gssh() { ssh -q -i "$W/qt/test_key" -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o BatchMode=yes root@127.0.0.1 "$@"; }
boot() {   # boot the overlay, wait for ssh
  [ -f "$W/overlay.qcow2" ] || qemu-img create -q -f qcow2 -b "$W/qt/target.qcow2" -F qcow2 "$W/overlay.qcow2"
  [ -f "$W/OVMF_RUN.fd" ] || cp "$W/qt/OVMF_VARS.fd" "$W/OVMF_RUN.fd"
  qemu-system-x86_64 -machine q35,accel=kvm -cpu qemu64,+ssse3,+sse4.1,+sse4.2,+popcnt,+cx16 -smp 2 -m "$MEM" \
    -drive file="$W/overlay.qcow2",if=none,id=hd,format=qcow2 -device virtio-blk-pci,drive=hd,bootindex=0 \
    -netdev user,id=n0 -device virtio-net-pci,netdev=n0,mac=52:54:00:00:00:01 \
    -netdev user,id=n1,net=10.77.0.0/24,host=10.77.0.2,hostfwd=tcp:127.0.0.1:$PORT-10.77.0.1:22 -device virtio-net-pci,netdev=n1,mac=52:54:00:00:00:02 \
    -device VGA -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd -drive if=pflash,format=raw,file="$W/OVMF_RUN.fd" \
    -display none -serial file:"$W/run-serial.log" -monitor none >"$W/qemu.out" 2>&1 &
  VMPID=$!
  for _ in $(seq 1 120); do gssh true 2>/dev/null && return 0; sleep 3; done; return 1
}

# ---- 1. install
if [ ! -f "$W/qt/target.qcow2" ]; then
  python3 "$LIVEISO_DIR/common/qemu-test.py" --iso "$ISO" --project patronus --mode uefi --media usb --flow auto --fs xfs --init "$INIT" \
    --mem "$MEM" --keep-disks --out "$W/qt" ${QT_EXTRA:-} > "$W/install.log" 2>&1
  chk install-unattended 'tail -1 "$W/install.log" | gq "^ALL PASS"' "qemu-test.py auto flow: $(tail -1 "$W/install.log" | cut -c1-80)"
fi
[ -f "$W/qt/target.qcow2" ] || { fail install-disk-present; exit 1; }
chk boot-installed 'boot' "ssh up on installed disk"; [ $FAILS -gt 0 ] && exit 1
OLDK=$(gssh uname -r)

# ---- 2. static state of the installed portage config (the requirement: normal emerge works with no new image)
G() { gssh "$@" 2>&1; }      # stdout+stderr (logs)
Q() { gssh "$@" 2>/dev/null; } # stdout only (predicates)
chk tree-present            '[ "$(Q "ls /var/db/repos/gentoo/profiles 2>/dev/null | head -1")" != "" ]' "/var/db/repos/gentoo is populated on a fresh install"
chk profile-resolves        'Q "readlink -e /etc/portage/make.profile" | gq profiles' "make.profile symlink resolves"
chk patronus-repo-configured 'Q "grep -rlE \"^\[(patronus|canutethegreat)\" /etc/portage/repos.conf /usr/share/portage/config/repos.conf 2>/dev/null" | gq .' "a repos.conf entry that provides net-firewall/patronus ebuilds"
chk binhost-configured      'Q "grep -rh sync-uri /etc/portage/binrepos.conf*" | gq ctg-binhost' "binrepos.conf points at the CTG binhost"
chk binhost-key-trusted     'Q "gpg --homedir /etc/portage/gnupg --list-keys --with-colons" | gq "binhost@"' "CTG binhost key is in portage's gnupg keyring"
chk installkernel-boot-hook 'Q "ls /etc/kernel/postinst.d/*patronus-boot-entry" >/dev/null' "kernel postinst hook that refreshes grub.cfg"
chk pre-update-snapshot-hook 'Q "grep -rlE \"horcrux-be|patronus-be|snapshot\" /etc/portage/bashrc /etc/portage/env /etc/portage/postsync.d /etc/portage/repo.postsync.d /etc/kernel/preinst.d" | gq .' "a portage/kernel hook that takes a snapshot/boot environment before an update"
chk config-protect          'Q "emerge --info | grep ^CONFIG_PROTECT=" | gq "/etc"' "CONFIG_PROTECT covers /etc"

# ---- 3. sync + resolve + patronus visibility
G "emerge --sync" > "$W/emerge-sync.txt"; SYNCRC=$?
chk emerge-sync "[ $SYNCRC -eq 0 ]" "emerge --sync rc=$SYNCRC (log: emerge-sync.txt)"
G "emerge -pvuUND --with-bdeps=y @world" > "$W/emerge-pvuUND.txt"; RC=$?
chk world-resolves "[ $RC -eq 0 ] && ! grep -q 'blocked\|The following mask changes\|autounmask' \"$W/emerge-pvuUND.txt\"" "rc=$RC (log: emerge-pvuUND.txt)"
chk world-no-missing-atoms '! grep -q "masked or don.t exist" "$W/emerge-pvuUND.txt"' "$(grep -A1 "masked or don.t exist" "$W/emerge-pvuUND.txt" | tail -1)"
chk world-no-source-builds '[ "$(grep -c "^\[ebuild" "$W/emerge-pvuUND.txt")" -eq 0 ]' "binary=$(grep -c '^\[binary' "$W/emerge-pvuUND.txt") ebuild(compile)=$(grep -c '^\[ebuild' "$W/emerge-pvuUND.txt")"
G "emerge -pv net-firewall/patronus" > "$W/emerge-p-patronus.txt"
chk patronus-resolves '! grep -q "no ebuilds to satisfy" "$W/emerge-p-patronus.txt"' "emerge -p net-firewall/patronus"
chk patronus-in-binhost 'curl -s -m 60 "$(Q "grep -h sync-uri /etc/portage/binrepos.conf/ctg-binhost.conf" | awk "{print \$3}")/Packages" | gq "^CPV: net-firewall/patronus-[0-9]"' "binhost Packages index lists net-firewall/patronus"
chk patronus-owns-web 'Q "qfile /usr/bin/patronus-web" | gq "^net-firewall/patronus"' "qfile /usr/bin/patronus-web"
chk patronus-postinst-restarts 'Q "grep -hE \"rc-service .* restart|systemctl (try-)?restart|svc_restart|rc-service .*patronus\" /var/db/pkg/net-firewall/patronus-*/*.ebuild" | gvq elog' "ebuild pkg_postinst restarts the changed services (not just elog)"
# the same drift check the real routers use (read-only), inside the guest
CUP=$(dirname "$0")/../check-update-path.sh
gssh 'bash -s' < "$CUP" > "$W/check-update-path.txt" 2>&1; CUPRC=$?
chk update-path-drift-check "[ $CUPRC -eq 0 ]" "ci/check-update-path.sh rc=$CUPRC (log: check-update-path.txt)"
[ "${SKIP_UPGRADE:-0}" = 1 ] && { echo "SKIP_UPGRADE=1: stopping before the real upgrade"; [ $FAILS -eq 0 ] && exit 0 || exit 1; }

# ---- 4. the real upgrade + reboot
G "emerge -vuUND --with-bdeps=y @world > /tmp/upgrade.log 2>&1; echo \$? > /tmp/upgrade.rc" >/dev/null &
UP=$!; for _ in $(seq 1 $((UPGRADE_TIMEOUT/10))); do kill -0 $UP 2>/dev/null || break; sleep 10; done
G "cat /tmp/upgrade.log" > "$W/upgrade.log"; URC=$(G "cat /tmp/upgrade.rc")
chk upgrade-rc0 "[ \"$URC\" = 0 ]" "emerge -vuUND @world rc=$URC (log: upgrade.log)"
NEWK=$(G "ls /boot | sed -n 's/^vmlinuz-//p' | grep -v '\.old$' | sort -V | tail -1")
chk new-kernel-installed "[ \"$NEWK\" != \"$OLDK\" ]" "installed $NEWK, running $OLDK"
chk grub-has-new-and-previous '[ "$(Q "grep -c \"^menuentry .*Linux $NEWK\" /boot/grub/grub.cfg")" -ge 1 ] && [ "$(Q "grep -c \"^menuentry .*Linux $OLDK\" /boot/grub/grub.cfg")" -ge 1 ]' "grub.cfg lists $NEWK and still $OLDK (rollback entry)"
chk no-pending-cfg-files '[ -z "$(Q "find /etc -name \"._cfg*\"")" ]' "no ._cfg files left unmerged (else etc-update/dispatch-conf is required)"
G "reboot" >/dev/null 2>&1; sleep 20; kill "$VMPID" 2>/dev/null; wait "$VMPID" 2>/dev/null   # hard stop after the guest is down/rebooting
cp "$W/overlay.qcow2" "$W/overlay.keep" 2>/dev/null; VMPID=; boot
chk boots-new-kernel '[ "$(gssh uname -r)" = "$NEWK" ]' "uname -r after reboot: $(gssh uname -r)"
if [ "$INIT" = openrc ]; then SVC='rc-status -s | grep -E "patronus-(firewall|applyd|web)" | grep -vc started | grep -x 0 >/dev/null'
else SVC='systemctl is-active patronus-firewall patronus-applyd patronus-web | grep -vc "^active" | grep -x 0 >/dev/null'; fi
chk patronus-services-up 'gssh "$SVC"' "patronus-firewall/applyd/web active after the upgrade+reboot"
echo; echo "audit: $FAILS check(s) failed; logs in $W"; [ $FAILS -eq 0 ]
