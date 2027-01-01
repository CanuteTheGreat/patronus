#!/bin/bash
# lane-gate.sh openrc <bundle-dir>: the package updater of a GL-AR750S root (NAND tier, `NOR_CI_NAND=1 qemu-bundle.sh`) that is ONE VERSION OLDER than the
# LIVE lane, against the LIVE lanes (nothing is served from this host): https://binhost.errant.solutions/mips/ar750s first, the GitHub mirror release
# mips-ar750s second, exactly the sources the image ships (docs/embedded-routers.md 14.8, 14.10). QEMU malta (MIPS 24Kc big endian, 128 MB), the shipped root as
# it is (its key, pkg.conf, world list, base list), the WAN port reaches the internet through QEMU's user network.
#   A  normal sources: `patronus-update packages check` lists the updates; the world list without the kernel package is updated with `patronus-pkg update`:
#      the service package (hostapd) is installed with no reboot; the layer's binary is the one found in /usr
#   B  the first source blocked (binhost.errant.solutions -> 127.0.0.1 in the guest), fresh /data: the same update comes from GitHub (status.json says so)
# The kernel package of this board (a uImage in NOR) is judged by tests/nor-kernel-test.sh section 14 (U-Boot simulator, not real U-Boot on a Slate).
# Env: RESULTS, BOOT_TIMEOUT, GATE_SSHP, GATE_QEMU. Prints PASS/FAIL, "FAILED: none" when all passed. GATEMETRIC lines carry what was seen.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
INIT=${1:?usage: lane-gate.sh openrc <bundle-dir>}; I=$(readlink -f "${2:?bundle dir}")
[ "$INIT" = openrc ] || { echo "lane-gate: only the OpenRC root is covered"; exit 2; }
K=$I/vmlinux.elf; KEY=$I/ci_ed25519; QEMU=${GATE_QEMU:-qemu-system-mips}
RES=${RESULTS:-/tmp/slate-lane-$INIT}; mkdir -p "$RES"; : > "$RES/results.txt"
TMO=${BOOT_TIMEOUT:-1500}; SSHP=${GATE_SSHP:-2424}
W=$(mktemp -d "${TMPDIR:-/tmp}/slate-lane.XXXXXX"); [ -n "$W" ] && [ -d "$W" ] || exit 1
QP=; trap 'kill $QP 2>/dev/null; rm -rf "$W"' EXIT
fails=()
pass() { echo "PASS: $*" | tee -a "$RES/results.txt"; }
fail() { echo "FAIL: $*" | tee -a "$RES/results.txt"; fails+=("$1"); }
has() { case "$2" in *"$3"*) pass "$1";; *) fail "$1 (no '$3' in: $(echo "$2" | tail -6 | tr '\n' '|'))";; esac; }
SSHO=(-i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=15 -o KexAlgorithms=curve25519-sha256 -o BatchMode=yes)
R() { ssh "${SSHO[@]}" -p $SSHP root@127.0.0.1 "$@"; }
unsquashfs -q -d "$W/r" "$I/$INIT/root.img" >/dev/null || { echo "unsquashfs failed"; exit 1; }
[ -x "$W/r/usr/sbin/patronus-pkg" ] && [ -s "$W/r/etc/patronus/pkg/world" ] || { echo "FAIL: this image has no patronus-pkg or no world list"; exit 1; }
cp "$W/r/usr/share/patronus/pkg/base-installed" "$RES/base-installed.txt"; cp "$W/r/etc/patronus/pkg/world" "$RES/world.txt"; cp "$W/r/etc/patronus/pkg/pkg.conf" "$RES/pkg.conf"
echo "GATEMETRIC image base list: $(tr '\n' ';' < "$RES/base-installed.txt")" | tee -a "$RES/results.txt"
mksquashfs "$W/r" "$W/root.img" -comp xz -b 256K -noappend -no-xattrs -all-root -quiet >/dev/null; rm -rf "$W/r"
boot() {
  rm -f "$W/data.img"; truncate -s 256M "$W/data.img"; mkfs.ext4 -q -F -L patronus_data "$W/data.img"
  t0=$(date +%s)
  $QEMU -M malta -cpu 24Kc -m 128 -kernel "$K" \
    -drive file="$W/root.img",format=raw,if=ide,index=0 -drive file="$W/data.img",format=raw,if=ide,index=1,cache=unsafe \
    -append "root=/dev/sda rootfstype=squashfs ro console=ttyS0 init=/usr/sbin/patronus-init patronus.data=/dev/sdb panic=-1" \
    -nographic -monitor none -serial file:"$RES/serial-$1.txt" -no-reboot \
    -netdev user,id=lan,net=10.0.66.0/24,host=10.0.66.2,dhcpstart=10.0.66.20,hostfwd=tcp:127.0.0.1:$SSHP-10.0.66.1:22 -device pcnet,netdev=lan,romfile= \
    -netdev user,id=wan,net=10.0.2.0/24 -device pcnet,netdev=wan,romfile= &
  QP=$!
  until R true 2>/dev/null; do kill -0 $QP 2>/dev/null || { fail "boot $1: QEMU exited"; return 1; }; [ $(( $(date +%s) - t0 )) -gt "$TMO" ] && { fail "boot $1: no ssh"; return 1; }; sleep 8; done
  R 'patronus-guard ok' >/dev/null 2>&1
  sleep 90   # services and the WAN address settle on TCG
}
stop() { R sync >/dev/null 2>&1; kill $QP 2>/dev/null; wait $QP 2>/dev/null; QP=; }
for V in A B; do
  boot $V || { echo "FAILED: boot $V"; exit 1; }
  if [ $V = B ]; then R 'echo "127.0.0.1 binhost.errant.solutions" >> /etc/hosts'; has "B: the first source is blocked in the guest" "$(R 'wget -q -T 10 -O /dev/null https://binhost.errant.solutions/mips/ar750s/Packages >/dev/null 2>&1; echo rc=$?')" "rc=1"; fi
  base=$(R 'patronus-pkg list'); echo "GATEMETRIC $V installed before: $(echo "$base" | tr '\n' ';')" | tee -a "$RES/results.txt"
  has "$V: the image lists the service package it was built from" "$base" "net-wireless/hostapd"
  has "$V: and the kernel package" "$base" "sys-kernel/patronus-kernel-ar750s"
  tbl=$(R 'patronus-update packages check' 2>&1)
  echo "GATEMETRIC $V table: $(echo "$tbl" | tr '\n' '|' | cut -c1-700)" | tee -a "$RES/results.txt"
  has "$V: the updates are listed (hostapd)" "$tbl" "net-wireless/hostapd"
  has "$V: the updates are listed (kernel)" "$tbl" "sys-kernel/patronus-kernel-ar750s"
  has "$V: the kernel package says it needs a restart of the router" "$tbl" "a restart of the router"
  src=$(R 'grep -o "\"source\":\"[^\"]*\"" /var/lib/patronus/pkg/status.json | head -1')
  echo "GATEMETRIC $V source: $src" | tee -a "$RES/results.txt"
  if [ $V = A ]; then has "A: the index came from the home binhost" "$src" "binhost.errant.solutions"; else has "B: the index came from GitHub" "$src" "github.com"; fi
  R 'cd /etc/patronus/pkg && cp world world.full && grep -v patronus-kernel world.full > world.svc && cp world.svc world'
  up0=$(R 'cut -d. -f1 /proc/uptime'); out=$(R 'patronus-pkg update' 2>&1); rc=$?; up1=$(R 'cut -d. -f1 /proc/uptime')
  [ $rc = 0 ] && pass "$V: patronus-pkg update installed the service package (rc 0)" || { fail "$V: update rc=$rc"; echo "$out" | tail -12 | sed 's/^/    | /' | tee -a "$RES/results.txt"; echo "GATEMETRIC $V events: $(R 'patronus-pkg events | tail -8' | tr '\n' '|')" | tee -a "$RES/results.txt"; echo "GATEMETRIC $V guard: $(R 'patronus-guard check 2>&1' | tr '\n' '|')" | tee -a "$RES/results.txt"; }
  [ "$up1" -ge "$up0" ] && pass "$V: no reboot (uptime $up0 -> $up1)" || fail "$V: the device rebooted"
  now=$(R 'patronus-pkg list'); echo "GATEMETRIC $V installed after: $(echo "$now" | tr '\n' ';')" | tee -a "$RES/results.txt"
  [ "$now" != "$base" ] && pass "$V: the installed list changed" || fail "$V: installed list unchanged"
  has "$V: overlay stacked on /usr" "$(R 'grep " /usr " /proc/mounts')" overlay
  has "$V: the layer's hostapd is the one in /usr/sbin" "$(R 'ls /data/pkg/layers/*/usr/sbin/hostapd; readlink -f /usr/sbin/hostapd; hostapd -v 2>&1 | head -1')" "hostapd v2.11"
  has "$V: the table says restart of its service only" "$(R 'patronus-pkg table')" "only a restart of its service"
  has "$V: the events record the update" "$(R 'patronus-pkg events')" "generation"
  [ $V = B ] && has "B: status.json names the GitHub source" "$(R 'cat /var/lib/patronus/pkg/status.json')" "github.com"
  R 'cd /etc/patronus/pkg && cp world.full world'
  stop
done
echo
if [ ${#fails[@]} -eq 0 ]; then echo "FAILED: none"; else echo "FAILED: ${fails[*]}"; exit 1; fi
