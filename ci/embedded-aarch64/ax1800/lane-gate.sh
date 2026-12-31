#!/bin/bash
# lane-gate.sh openrc <image-dir>: the package updater of an image that is ONE VERSION OLDER than the live lane, against the LIVE lanes (no repository
# on this host): https://binhost.errant.solutions/arm64/ax1800 first, the public GitHub mirror release arm64-ax1800 second, as the device reads them
# (docs/embedded-routers.md 14.8, 14.11). The shipped root is used byte for byte (its own key, pkg.conf, world list and base list from the lane it was built from),
# plus only the virt kmods the other gates use. Two boots, each on a fresh /data:
#   A  normal sources: `patronus-update packages` lists the updates; the world list WITHOUT the kernel package is updated by `patronus-pkg update`: the service
#      package (hostapd) is installed with no reboot (overlay stacked, the layer's hostapd is the one that runs, the table says restart only);
#   B  the first source blocked (binhost.errant.solutions -> 127.0.0.1 in the guest): the same update comes from GitHub (status.json names the source).
# The kernel package is judged by rollback-gate.sh (real U-Boot) with LIVE=1. Env: VIRT_KERNEL, UNIT_DIR (ci_ed25519), RESULTS, BOOT_TIMEOUT, KMOD_CACHE, GATE_SSHP.
# Prints PASS/FAIL, "FAILED: none" when all passed; GATEMETRIC lines carry the versions seen.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
I=$(readlink -f "${2:?usage: lane-gate.sh openrc <image-dir>}")
K=${VIRT_KERNEL:?VIRT_KERNEL}; KEY=${UNIT_DIR:?UNIT_DIR}/ci_ed25519
RES=${RESULTS:-/out/lane-openrc}; mkdir -p "$RES"; : > "$RES/results.txt"
TMO=${BOOT_TIMEOUT:-1200}; SSHP=${GATE_SSHP:-2423}
ACCEL=tcg; [ -w /dev/kvm ] && [ "$(uname -m)" = aarch64 ] && ACCEL=kvm
W=$(mktemp -d "${TMPDIR:-/tmp}/ax-lane.XXXXXX"); [ -n "$W" ] && [ -d "$W" ] || exit 1
QP=; trap 'kill $QP 2>/dev/null; rm -rf "$W"' EXIT
fails=()
pass() { echo "PASS: $*" | tee -a "$RES/results.txt"; }
fail() { echo "FAIL: $*" | tee -a "$RES/results.txt"; fails+=("$1"); }
has() { case "$2" in *"$3"*) pass "$1";; *) fail "$1 (no '$3' in: $(echo "$2" | tail -6 | tr '\n' '|'))";; esac; }
SSHO=(-i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=15)
R() { ssh "${SSHO[@]}" -p $SSHP root@127.0.0.1 "$@"; }
unsquashfs -q -d "$W/r" "$(ls "$I"/root.squashfs)" >/dev/null || { echo "unsquashfs failed"; exit 1; }
[ -x "$W/r/usr/sbin/patronus-pkg" ] && [ -s "$W/r/etc/patronus/pkg/world" ] || { echo "FAIL: this image has no patronus-pkg or no world list"; exit 1; }
KV=$(ls "$W/r/lib/modules"); rm -rf "$W/r/lib/modules/$KV" "$W/r/etc/modules.d"; mkdir -p "$W/r/etc/modules.d"
sh "$HERE/fetch-kmods.sh" virt "$W/r" "${KMOD_CACHE:-/cache/kmods}" || exit 1
depmod -b "$W/r" "$KV"; : > "$W/r/etc/patronus/qemu-kmods"
cp "$W/r/usr/share/patronus/pkg/base-installed" "$RES/base-installed.txt"; cp "$W/r/etc/patronus/pkg/world" "$RES/world.txt"
echo "GATEMETRIC image base list: $(tr '\n' ';' < "$RES/base-installed.txt")" | tee -a "$RES/results.txt"
# stand-in, stated in the results: the virt guest has no radios and no board network, so the boot guard's own checks "network" and "hostapd" cannot pass in it;
# the health check that follows a service restart keeps ssh and the web UI
printf 'GUARD_CHECKS="ssh web"\n' > "$W/r/etc/patronus/boot-guard.conf"
echo "GATEMETRIC stand-in: boot guard checks cut to 'ssh web' (no radios, no board network in the virt guest)" | tee -a "$RES/results.txt"
mksquashfs "$W/r" "$W/root.img" -comp xz -b 256K -noappend -no-xattrs -all-root -quiet >/dev/null; rm -rf "$W/r"
boot() { # fresh data disk when $1 = fresh
  [ "${1:-}" = fresh ] && { rm -f "$W/data.img"; truncate -s 256M "$W/data.img"; mkfs.ext4 -q -F -L patronus_data "$W/data.img"; }
  t0=$(date +%s)
  qemu-system-aarch64 -M virt -accel $ACCEL -cpu $([ $ACCEL = kvm ] && echo host || echo cortex-a53) -smp 2 -m 512 \
    -kernel "$K" -append "root=/dev/vda rootfstype=squashfs ro console=ttyAMA0 patronus.data=/dev/vdb panic=-1" \
    -drive file="$W/root.img",if=virtio,format=raw,readonly=on -drive file="$W/data.img",if=virtio,format=raw \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:$SSHP-:22 -device virtio-net-pci,netdev=n0 \
    -display none -monitor none -serial file:"$RES/serial-$1.txt" -no-reboot &
  QP=$!
  until R true 2>/dev/null; do kill -0 $QP 2>/dev/null || { fail "boot: QEMU exited"; return 1; }; [ $(( $(date +%s) - t0 )) -gt "$TMO" ] && { fail "boot: no ssh"; return 1; }; sleep 8; done
  sleep 60   # services settle on TCG
}
stop() { R sync >/dev/null 2>&1; kill $QP 2>/dev/null; wait $QP 2>/dev/null; QP=; }
variant() { # name block
  v=$1
  boot fresh-$v 2>/dev/null || true
}
for V in A B; do
  boot fresh || { echo "FAILED: boot"; exit 1; }
  R 'date -u +%s' >/dev/null
  if [ $V = B ]; then R 'echo "127.0.0.1 binhost.errant.solutions" >> /etc/hosts'; has "$V: the first source is blocked in the guest" "$(R 'wget -q -T 10 -O /dev/null https://binhost.errant.solutions/arm64/ax1800/Packages 2>&1; echo rc=$?')" "rc=1"; fi
  base=$(R 'patronus-pkg list')
  has "$V: the image lists the lane's packages it was built from" "$base" "net-wireless/hostapd"
  has "$V: and the kernel package" "$base" "sys-kernel/patronus-kernel-ax1800"
  R 'patronus-pkg check' > "$W/check.out" 2>&1; rc=$?
  tbl=$(R 'patronus-update packages check' 2>&1)
  echo "GATEMETRIC $V table: $(echo "$tbl" | tr '\n' '|' | cut -c1-600)" | tee -a "$RES/results.txt"
  has "$V: the updates are listed (hostapd)" "$tbl" "net-wireless/hostapd"
  has "$V: the updates are listed (kernel)" "$tbl" "sys-kernel/patronus-kernel-ax1800"
  has "$V: the kernel package says it needs a restart of the router" "$tbl" "a restart of the router"
  src=$(R 'cat /var/lib/patronus/pkg/status.json /var/lib/patronus/pkg/plan.json 2>/dev/null | grep -o "\"source\":\"[^\"]*\"" | head -1')
  echo "GATEMETRIC $V source: $src" | tee -a "$RES/results.txt"
  if [ $V = A ]; then has "A: the index came from the home binhost" "$src" "binhost.errant.solutions"; else has "B: the index came from GitHub" "$src" "github.com"; fi
  # the service package alone: the world list without the kernel package (the kernel goes through the bootloader trial, rollback-gate.sh LIVE=1)
  R 'cd /etc/patronus/pkg && cp world world.full && grep -v patronus-kernel world.full > world.svc && cp world.svc world'
  up0=$(R 'cut -d. -f1 /proc/uptime'); out=$(R 'patronus-pkg update' 2>&1); rc=$?; up1=$(R 'cut -d. -f1 /proc/uptime')
  [ $rc = 0 ] && pass "$V: patronus-pkg update installed the service package (rc 0)" || { fail "$V: update rc=$rc"; echo "$out" | tail -12 | sed 's/^/    | /' | tee -a "$RES/results.txt"; echo "GATEMETRIC $V events: $(R 'patronus-pkg events | tail -8' | tr '\n' '|')" | tee -a "$RES/results.txt"; echo "GATEMETRIC $V guard: $(R 'patronus-guard check 2>&1' | tr '\n' '|')" | tee -a "$RES/results.txt"; }
  [ "$up1" -ge "$up0" ] && pass "$V: no reboot (uptime $up0 -> $up1)" || fail "$V: the device rebooted"
  now=$(R 'patronus-pkg list')
  echo "GATEMETRIC $V installed after: $(echo "$now" | tr '\n' ';')" | tee -a "$RES/results.txt"
  [ "$now" != "$base" ] && pass "$V: the installed list changed" || fail "$V: installed list unchanged ($now)"
  has "$V: overlay stacked on /usr" "$(R 'grep " /usr " /proc/mounts')" overlay
  has "$V: the running hostapd is the layer's (Patronus build)" "$(R 'grep -c patronus_authfail_max /usr/sbin/hostapd; hostapd -v 2>&1 | head -1')" "hostapd v2.11"
  has "$V: the table says restart of its service only" "$(R 'patronus-pkg table')" "only a restart of its service"
  has "$V: the events record the update" "$(R 'patronus-pkg events')" "generation"
  [ $V = B ] && has "B: status.json names the GitHub source" "$(R 'cat /var/lib/patronus/pkg/status.json')" "github.com"
  R 'cd /etc/patronus/pkg && cp world.full world'
  stop
done
echo
if [ ${#fails[@]} -eq 0 ]; then echo "FAILED: none"; else echo "FAILED: ${fails[*]}"; exit 1; fi
