#!/usr/bin/env bash
# Run on an x86-64 KVM host. Use an empty work directory for each proof.
set -euo pipefail
umask 077
iso=$(realpath "${1:?usage: run-upgrade-audit.sh VERIFIED_ISO WORKDIR}")
mkdir -p "${2:?usage: run-upgrade-audit.sh VERIFIED_ISO WORKDIR}"
work=$(realpath "$2")
repo=$(cd "$(dirname "$0")/../.." && pwd)
install="$work/install"
mem=${MEM:-5120}
init=${INIT_MODE:-openrc}
case $init in openrc|systemd) ;; *) echo "Set INIT_MODE to openrc or systemd" >&2; exit 2 ;; esac
vm_pid=
cleanup() {
    if [[ -n $vm_pid ]]; then
        kill "$vm_pid" 2>/dev/null || true
        wait "$vm_pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT
check() { printf 'CHECK %s\n' "$*"; }

if [[ -e $install ]]; then
    echo "Use a fresh work directory" >&2
    exit 1
fi
printf 'Baseline ISO SHA256 %s\n' "$(sha256sum "$iso" | cut -d' ' -f1)"
python3 "$repo/gentoo/live-iso/common/qemu-test.py" --iso "$iso" --project patronus \
    --mode uefi --media usb --flow auto --fs zfs --zfs-raid single --init "$init" \
    --mem "$mem" --install-only --keep-disks --out "$install" > "$work/install.log" 2>&1
grep -Fxq 'ALL PASS patronus uefi usb auto zfs (install only)' "$work/install.log"
check "fresh $init ZFS install passed"

# QEMU allocates an unused loopback SSH port and reports it through the monitor.
monitor="$work/monitor"
qemu-system-x86_64 -machine q35,accel=kvm \
    -cpu qemu64,+ssse3,+sse4.1,+sse4.2,+popcnt,+cx16 -smp 2 -m "$mem" \
    -drive "file=$install/target.qcow2,if=none,id=hd,format=qcow2" -device virtio-blk-pci,drive=hd,bootindex=0 \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
    -drive "if=pflash,format=raw,file=$install/OVMF_VARS.fd" \
    -netdev user,id=wan -device virtio-net-pci,netdev=wan,mac=52:54:00:00:00:01 \
    -netdev user,id=lan,net=10.77.0.0/24,host=10.77.0.2,hostfwd=tcp:127.0.0.1:0-10.77.0.1:22 \
    -device virtio-net-pci,netdev=lan,mac=52:54:00:00:00:02 \
    -display none -serial "file:$work/serial.log" -monitor "unix:$monitor,server=on,wait=off" \
    > "$work/qemu.log" 2>&1 &
vm_pid=$!
port=$(python3 - "$monitor" <<'PY'
import re
import socket
import sys
import time

sock = socket.socket(socket.AF_UNIX)
for _ in range(60):
    try:
        sock.connect(sys.argv[1])
        break
    except (FileNotFoundError, ConnectionRefusedError):
        time.sleep(1)
else:
    sys.exit("QEMU monitor did not start")
sock.settimeout(5)
with sock:
    sock.sendall(b"info usernet\n")
    output = b""
    while match := sock.recv(4096):
        output += match
        port = re.search(rb"TCP\[HOST_FORWARD\]\s+\d+\s+127\.0\.0\.1\s+(\d+)\s+10\.77\.0\.1\s+22", output)
        if port:
            print(port[1].decode())
            break
    else:
        sys.exit("QEMU SSH forward is absent")
PY
)
guest() {
    ssh -q -i "$install/test_key" -p "$port" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o ConnectTimeout=4 -o BatchMode=yes root@127.0.0.1 "$@"
}
boot_id() { guest cat /proc/sys/kernel/random/boot_id; }
wait_boot() {
    local previous=${1:-} current
    for _ in $(seq 1 120); do
        kill -0 "$vm_pid" || return 1
        if current=$(boot_id) && [[ -n $current && $current != "$previous" ]]; then
            return 0
        fi
        sleep 3
    done
    echo "Guest did not reach SSH on a new boot" >&2
    return 1
}
reboot_guest() {
    local previous
    previous=$(boot_id)
    guest reboot || true
    wait_boot "$previous"
}
capture() {
    local target=$1
    for _ in $(seq 1 60); do
        if guest bash -s -- "$init" < "$repo/ci/upgrade-path/guest-state.sh" > "$target"; then
            return 0
        fi
        sleep 3
    done
    echo "Guest services, routing or firewall did not reach a healthy state" >&2
    return 1
}

wait_boot
capture "$work/before"
old_kernel=$(guest uname -r)
old_product=$(guest 'portageq best_version / net-firewall/patronus')
old_be=$(guest 'findmnt -n -o SOURCE /')
printf 'Before update %s, %s, %s\n' "$old_product" "$old_kernel" "$old_be"

# Keep Portage logs in this private work directory. The workflow reports only checks.
guest 'NOCOLOR=true emerge --sync' > "$work/sync.log" 2>&1
guest 'NOCOLOR=true emerge --color=n --pretend --verbose --update --deep --newuse --with-bdeps=y --getbinpkg @world' \
    > "$work/plan.log" 2>&1
! grep -Eq '\[blocks|masked or don.t exist|changes are necessary' "$work/plan.log" || {
    echo '@world requires manual package resolution' >&2; exit 1;
}
planned_binpkg() {
    local atom=$1 previous=$2
    awk -v atom="$atom" -v previous="$previous" '
        /^\[binary / {
            for (i = 1; i <= NF; i++) {
                if (index($i, atom "-") != 1) continue
                candidate = $i
                sub(/:.*/, "", candidate)
                # Portage appends the numerical binpkg build ID to the CPV.
                sub(/-[0-9]+$/, "", candidate)
                if (candidate != previous) print candidate
            }
        }
    ' "$work/plan.log"
}
new_product=$(planned_binpkg net-firewall/patronus "$old_product")
new_kernel_cpv=$(planned_binpkg sys-kernel/gentoo-kernel-bin "sys-kernel/gentoo-kernel-bin-${old_kernel%-gentoo-dist-bin}")
new_kernel=${new_kernel_cpv:+${new_kernel_cpv#sys-kernel/gentoo-kernel-bin-}-gentoo-dist-bin}
[[ -n $new_product && $new_product != "$old_product" && -n $new_kernel && $new_kernel != "$old_kernel" ]] || {
    echo 'Expected a newer Patronus binpkg and a newer distribution kernel in the @world plan' >&2
    exit 1
}
guest 'grep -ilE "^verify-signature[[:space:]]*=[[:space:]]*true" /etc/portage/binrepos.conf/* >/dev/null'
check "binary update planned for $new_product and $new_kernel"

# Record a baseline with the supported BE command. An upgrade must preserve the
# older kernel and be able to boot the cloned baseline after a real reboot.
guest 'horcrux-be snapshot upgrade-proof'
guest 'NOCOLOR=true emerge --color=n --update --deep --newuse --with-bdeps=y --getbinpkg @world' > "$work/emerge.log" 2>&1
[[ $(guest 'portageq best_version / net-firewall/patronus') == "$new_product" ]]
check '@world merged the newer Patronus package'
guest bash -s -- "$new_kernel" "$old_kernel" <<'GUEST'
set -eu
for kernel in "$@"; do
    test -s "/boot/vmlinuz-$kernel"
    test -s "/boot/initramfs-$kernel.img"
    grep -Fq "$kernel" /boot/grub/grub.cfg
done
GUEST
check 'installkernel and GRUB retained a bootable pair for both kernels'

reboot_guest
[[ $(guest uname -r) == "$new_kernel" ]]
[[ $(guest 'portageq best_version / net-firewall/patronus') == "$new_product" ]]
capture "$work/upgraded"
cmp -s "$work/before" "$work/upgraded"
check "reboot into $new_kernel preserved $init services, routing and firewall"

guest "horcrux-be rollback '${old_be##*/}@upgrade-proof'"
reboot_guest
[[ $(guest uname -r) == "$old_kernel" ]]
[[ $(guest 'portageq best_version / net-firewall/patronus') == "$old_product" ]]
[[ $(guest 'findmnt -n -o SOURCE /') != "$old_be" ]]
capture "$work/rolled-back"
cmp -s "$work/before" "$work/rolled-back"
check "rollback boot recovered $old_product and $old_kernel with services, routing and firewall intact"
