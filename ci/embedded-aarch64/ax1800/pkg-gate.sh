#!/bin/bash
# pkg-gate.sh openrc <image-dir>: the package updater (patronus-pkg, docs/embedded-routers.md 14) inside a booted GL-AX1800 root on QEMU
# aarch64 virt (plain kernel boot like qemu-gate.sh), against a SIGNED gpkg repository served from the host (10.0.2.2), real overlayfs.
# The shipped root is used as it is, plus: a demo service package `app-misc/pkgdemo` (OpenRC service + health script), the gate's own binhost
# key in place of the shipped one, a pkg.conf that names the host. What this proves (guest, real busybox/gpgv/xz/overlayfs):
#   one_package         a newer signed package -> only its service restarts, no reboot, overlay stacked, base root untouched, new version after a reboot too
#   bad_signature       index signed by a foreign key -> refused, nothing downloaded, nothing changed
#   disk_full           not enough room on /data -> refused BEFORE the first package download
#   broken_service      new version whose service dies -> health check fails, the old generation is stacked again and its service restarted
#   downgrade           the source offers an older version -> refused
#   power_cut           the update is cut at unpack / mount / current (guest killed), the next boot is healthy, a rerun succeeds
# NOT here: kernel packages (they need the U-Boot trial: rollback-gate.sh rig, see docs 14.4 / result.md), the UBI side (nandsim).
# Env: VIRT_KERNEL, UNIT_DIR (ci_ed25519), RESULTS, BOOT_TIMEOUT, KMOD_CACHE, GATE_SSHP, GATE_SRVP. Prints PASS/FAIL, "FAILED: none" when all passed.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
INIT=${1:?usage: pkg-gate.sh openrc <image-dir>}; I=$(readlink -f "${2:?image dir}")
[ "$INIT" = openrc ] || { echo "pkg-gate: only the OpenRC root is covered"; exit 2; }
K=${VIRT_KERNEL:?VIRT_KERNEL}; KEY=${UNIT_DIR:?UNIT_DIR}/ci_ed25519
RES=${RESULTS:-/out/pkg-$INIT}; mkdir -p "$RES"; : > "$RES/results.txt"
TMO=${BOOT_TIMEOUT:-1200}
SSHP=${GATE_SSHP:-2422}; SRVP=${GATE_SRVP:-18090}
ACCEL=tcg; [ -w /dev/kvm ] && [ "$(uname -m)" = aarch64 ] && ACCEL=kvm
W=$(mktemp -d "${TMPDIR:-/tmp}/ax-pkg.XXXXXX"); [ -n "$W" ] && [ -d "$W" ] || exit 1
QP=; SRV=; trap 'kill $QP $SRV 2>/dev/null; rm -rf "$W"' EXIT
fails=()
pass() { echo "PASS: $*" | tee -a "$RES/results.txt"; }
fail() { echo "FAIL: $*" | tee -a "$RES/results.txt"; fails+=("$1"); }
eq() { [ "$2" = "$3" ] && pass "$1" || fail "$1 (got '$2', wanted '$3')"; }
has() { case "$2" in *"$3"*) pass "$1";; *) fail "$1 (no '$3' in: $(echo "$2" | tail -5 | tr '\n' '|'))";; esac; }
SSHO=(-i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=15)
R() { ssh "${SSHO[@]}" -p $SSHP root@127.0.0.1 "$@"; }

# --- keys: the gate's binhost key (trusted by the test root) and a foreign one ---
for k in bh foreign; do mkdir -m700 "$W/g-$k"; gpg --homedir "$W/g-$k" --batch --pinentry-mode loopback --passphrase '' --quick-generate-key "gate $k <$k@invalid.example>" ed25519 sign never >/dev/null 2>&1; done
FPR=$(gpg --homedir "$W/g-bh" --with-colons --fingerprint 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}')
FFPR=$(gpg --homedir "$W/g-foreign" --with-colons --fingerprint 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}')
CHOST=aarch64-unknown-linux-musl
TS=1900000000
repo() { # name: good|foreign|<ver...> ; repo NAME KEY VERSION [broken]
  name=$1 key=$2 ver=$3 kind=${4:-good}; TS=$((TS + 100)); home=$W/g-bh; [ "$key" = foreign ] && { home=$W/g-foreign; key=$FFPR; } || key=$FPR
  case "$kind" in
    broken) body=$'#!/bin/sh\necho broken-'"$ver"$' >&2\nexit 1\n' ;;
    *)      body=$'#!/bin/sh\necho '"$ver"$' > /run/pkgdemo.ver\nexec sleep 100000\n' ;;
  esac
  rm -rf "$W/rp-$name"
  python3 "$HERE/../../embedded-common/tests/mkrepo.py" "$W/rp-$name" --gnupg "$home" --key "$key" --timestamp "$TS" --chost $CHOST \
    --pkg app-misc/pkgdemo:$ver:1 --file usr/bin/pkgdemo-run="$body" --meta restart=pkgdemo --meta changes="pkgdemo_$ver" >/dev/null || { echo "mkrepo failed"; exit 1; }
}
serve() { rm -rf "$W/srv"/*; cp -a "$W/rp-$1/." "$W/srv/"; : > "$W/srv.log"; }
mkdir -p "$W/srv"
cat > "$W/srv.py" <<'PY'
import http.server, sys
d, logf, port = sys.argv[1:4]
class H(http.server.SimpleHTTPRequestHandler):
    def __init__(s, *a, **k): super().__init__(*a, directory=d, **k)
    def log_message(s, fmt, *a): open(logf, "a").write(f"{s.command} {s.path}\n")
http.server.ThreadingHTTPServer(("0.0.0.0", int(port)), H).serve_forever()
PY
python3 "$W/srv.py" "$W/srv" "$W/srv.log" "$SRVP" 2>/dev/null & SRV=$!

# --- the test root: shipped root + virt kmods + demo package as the BASE (1.0) + gate key + pkg.conf ---
unsquashfs -q -d "$W/r" "$(ls "$I"/root.squashfs)" >/dev/null || { echo "unsquashfs failed"; exit 1; }
KV=$(ls "$W/r/lib/modules"); rm -rf "$W/r/lib/modules/$KV" "$W/r/etc/modules.d"; mkdir -p "$W/r/etc/modules.d"
sh "$HERE/fetch-kmods.sh" virt "$W/r" "${KMOD_CACHE:-/cache/kmods}" || exit 1
depmod -b "$W/r" "$KV"; : > "$W/r/etc/patronus/qemu-kmods"
[ -x "$W/r/usr/sbin/patronus-pkg" ] || { echo "FAIL: this image has no patronus-pkg"; exit 1; }
gpg --homedir "$W/g-bh" --batch --export > "$W/r/usr/share/openpgp-keys/ctg-binhost.gpg"
# GATE_PKG_FROM_TREE=1: iterate on patronus-pkg without a new image (the final run uses the image as built)
[ "${GATE_PKG_FROM_TREE:-0}" = 1 ] && { install -m755 "$HERE/../../embedded-common/patronus-pkg" "$W/r/usr/libexec/patronus/patronus-pkg"; install -m644 "$HERE/../../embedded-common/pkg-index.awk" "$W/r/usr/libexec/patronus/pkg-index.awk"; echo "pkg-gate: NOTE patronus-pkg taken from the source tree, not the image"; }
printf '#!/bin/sh\necho 1.0 > /run/pkgdemo.ver\nexec sleep 100000\n' > "$W/r/usr/bin/pkgdemo-run"; chmod 755 "$W/r/usr/bin/pkgdemo-run"
cat > "$W/r/etc/init.d/pkgdemo" <<'EOF'
#!/sbin/openrc-run
description="pkg-gate demo service"
command=/usr/bin/pkgdemo-run
command_background=yes
pidfile=/run/pkgdemo.pid
EOF
chmod 755 "$W/r/etc/init.d/pkgdemo"; ln -sf /etc/init.d/pkgdemo "$W/r/etc/runlevels/default/pkgdemo"
printf '#!/bin/sh\nsleep 3\nkill -0 "$(cat /run/pkgdemo.pid 2>/dev/null)" 2>/dev/null\n' > "$W/r/usr/libexec/patronus/pkgdemo-health"; chmod 755 "$W/r/usr/libexec/patronus/pkgdemo-health"
echo 'app-misc/pkgdemo' >> "$W/r/etc/patronus/pkg/world"
echo 'app-misc/pkgdemo 1.0 1' >> "$W/r/usr/share/patronus/pkg/base-installed"
mkdir -p "$W/r/usr/share/patronus/pkg/contents/app-misc"; echo 'usr/bin/pkgdemo-run' > "$W/r/usr/share/patronus/pkg/contents/app-misc/pkgdemo"
cat > "$W/r/etc/patronus/pkg/pkg.conf" <<EOF
PKG_SOURCES="http://10.0.2.2:$SRVP"
PKG_CHOST=$CHOST
PKG_ELIBC=musl
PKG_HEALTH=/usr/libexec/patronus/pkgdemo-health
EOF
mksquashfs "$W/r" "$W/root.img" -comp xz -b 256K -noappend -no-xattrs -all-root -quiet >/dev/null; rm -rf "$W/r"
truncate -s 256M "$W/data.img"; mkfs.ext4 -q -F -L patronus_data "$W/data.img"

N=0
boot() {
  N=$((N + 1)); t0=$(date +%s)
  qemu-system-aarch64 -M virt -accel $ACCEL -cpu $([ $ACCEL = kvm ] && echo host || echo cortex-a53) -smp 2 -m 512 \
    -kernel "$K" -append "root=/dev/vda rootfstype=squashfs ro console=ttyAMA0 patronus.data=/dev/vdb panic=-1" \
    -drive file="$W/root.img",if=virtio,format=raw,readonly=on -drive file="$W/data.img",if=virtio,format=raw \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:$SSHP-:22 -device virtio-net-pci,netdev=n0 \
    -display none -monitor none -serial file:"$RES/serial-$N.txt" -no-reboot &
  QP=$!
  until R true 2>/dev/null; do
    kill -0 $QP 2>/dev/null || { fail "boot $N: QEMU exited"; return 1; }
    [ $(( $(date +%s) - t0 )) -gt "$TMO" ] && { fail "boot $N: no ssh after ${TMO}s"; return 1; }
    sleep 8
  done
  t1=$(date +%s); until [ -n "$(R 'cat /run/pkgdemo.ver 2>/dev/null' 2>/dev/null)" ]; do [ $(( $(date +%s) - t1 )) -gt 240 ] && break; sleep 5; done   # services settle (the demo service starts last, late on TCG)
  sleep 5
}
cut_power() { kill -9 $QP 2>/dev/null; wait $QP 2>/dev/null; QP=; }
stop() { R sync >/dev/null 2>&1; kill $QP 2>/dev/null; wait $QP 2>/dev/null; QP=; }
ver() { R 'cat /run/pkgdemo.ver 2>/dev/null' 2>/dev/null; }
gens() { R 'cat /data/pkg/current 2>/dev/null || echo 0'; }
reqs() { grep -c "\.gpkg" "$W/srv.log" 2>/dev/null || true; }

repo good11 bh 1.1; repo foreign12 foreign 1.2; repo broken12 bh 1.2 broken; repo old09 bh 0.9
boot || { echo "FAILED: boot"; exit 1; }
eq "base: demo service runs the base version" "$(ver)" 1.0
has "base: patronus-pkg is on the image" "$(R 'patronus-pkg list')" "app-misc/pkgdemo 1.0"

# bad signature
serve foreign12; out=$(R 'patronus-pkg update' 2>&1); rc=$?
[ $rc -ne 0 ] && pass "bad_signature: refused (rc $rc)" || fail "bad_signature: update succeeded"
eq "bad_signature: no package was downloaded" "$(reqs)" 0
eq "bad_signature: version unchanged" "$(ver)" 1.0
eq "bad_signature: generation unchanged" "$(gens)" 0

# full disk: leave ~1 MiB free on /data
serve good11
R 'f=$(df -k /data | awk "NR==2{print \$4}"); fallocate -l $((f - 1024))k /data/fill.bin 2>/dev/null || dd if=/dev/zero of=/data/fill.bin bs=1k count=$((f - 1024)) 2>/dev/null; sync' >/dev/null 2>&1
out=$(R 'patronus-pkg update' 2>&1); rc=$?
[ $rc -ne 0 ] && pass "disk_full: refused (rc $rc)" || fail "disk_full: update succeeded"
has "disk_full: says why" "$out" "not enough room"
eq "disk_full: nothing downloaded" "$(reqs)" 0
eq "disk_full: version unchanged" "$(ver)" 1.0
R 'rm -f /data/fill.bin; sync'

# one package, service restart only
serve good11; before=$(R 'cat /proc/uptime | cut -d. -f1')
out=$(R 'patronus-pkg update' 2>&1); rc=$?; after=$(R 'cat /proc/uptime | cut -d. -f1')
eq "one_package: exit code" "$rc" 0
[ "$rc" = 0 ] || echo "$out" | tail -12 | sed "s/^/    | /" | tee -a "$RES/results.txt"
eq "one_package: the service runs the new version" "$(ver)" 1.1
eq "one_package: generation 1" "$(gens)" 1
[ "$after" -ge "$before" ] && pass "one_package: no reboot" || fail "one_package: the device rebooted"
has "one_package: overlay on /usr" "$(R 'grep " /usr " /proc/mounts')" overlay
has "one_package: the table says what changed" "$(R 'patronus-pkg table')" "installed 1.0, available 1.1"
has "one_package: the table says service restart only" "$(R 'patronus-pkg table')" "only a restart of its service"
has "one_package: patronus-update status shows the packages" "$(R 'patronus-update packages')" "app-misc/pkgdemo"

# broken service
serve broken12; R 'patronus-pkg update' >"$W/o" 2>&1; rc=$?
[ $rc -ne 0 ] && pass "broken_service: update reports failure (rc $rc)" || fail "broken_service: update reported success"
sleep 5
eq "broken_service: old version runs again" "$(ver)" 1.1
eq "broken_service: generation is still 1" "$(gens)" 1
has "broken_service: events say why" "$(R 'patronus-pkg events')" "health"

# downgrade
serve old09; out=$(R 'patronus-pkg update' 2>&1); rc=$?
eq "downgrade: version unchanged" "$(ver)" 1.1
has "downgrade: says refused/older" "$out" "older"

# a reboot keeps generation 1 (settings and packages survive)
stop; boot || exit 1
eq "reboot: the updated package is mounted at the next start" "$(ver)" 1.1
eq "reboot: generation 1 still current" "$(gens)" 1

# power cut at every interesting step, each followed by a boot and a rerun (every round offers a newer version than the last)
i=2
for step in download unpack gen mount restart current; do
  i=$((i + 1)); nv=1.$i; repo pc$i bh $nv; serve pc$i
  prev=$(ver)
  R "PKG_CRASH_AT=$step patronus-pkg update" >/dev/null 2>&1; true
  echo "  .. $step: before the cut the demo service ran '$prev', generation $(gens)" | tee -a "$RES/results.txt"
  cut_power; boot || break
  got=$(ver)
  case $step in
    restart|current) { [ "$got" = "$prev" ] || [ "$got" = "$nv" ]; } && pass "power_cut at $step: healthy boot, demo service runs $got" || fail "power_cut at $step: demo version '$got'";;
    *) eq "power_cut at $step: healthy boot with the old set" "$got" "$prev";;
  esac
  R 'patronus-pkg update' > "$W/rerun.out" 2>&1; rrc=$?
  for t in 1 2 3 4 5 6; do [ "$(ver)" = "$nv" ] && break; sleep 5; done
  eq "power_cut at $step: a rerun reaches $nv" "$(ver)" "$nv"
  [ "$(ver)" = "$nv" ] || { echo "    rerun rc=$rrc: $(tail -5 "$W/rerun.out" | tr '\n' '|') events: $(R 'patronus-pkg events | tail -4' | tr '\n' '|')" | tee -a "$RES/results.txt"; }
done
stop
echo
if [ ${#fails[@]} -eq 0 ]; then echo "FAILED: none"; else echo "FAILED: ${fails[*]}"; exit 1; fi
