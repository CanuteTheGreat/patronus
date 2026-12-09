#!/usr/bin/env bash
set -euo pipefail
umask 077
work=$1
init=$2
port=$3
key=$4
repo=$(cd "$(dirname "$0")/../.." && pwd)
check() { printf 'CHECK %s\n' "$*"; }
guest() {
    ssh -q -i "$key" -p "$port" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o ConnectTimeout=4 -o BatchMode=yes root@127.0.0.1 "$@"
}
boot_id() { guest cat /proc/sys/kernel/random/boot_id; }
wait_boot() {
    local previous=${1:-} current
    for _ in $(seq 1 120); do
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
# A public rsync mirror can change a Manifest while it is being fetched; retry.
for attempt in 1 2 3 4; do
    guest 'NOCOLOR=true emerge --sync' > "$work/sync.log" 2>&1 && break
    [[ $attempt -lt 4 ]] || { echo 'emerge --sync failed four times' >&2; exit 1; }
    sleep 60
done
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
merged_binpkg() {
    local cpv=$1
    awk -v cpv="$cpv" '
        /^>>> Emerging binary / {
            for (i = 1; i <= NF; i++) {
                candidate = $i
                sub(/:.*/, "", candidate)
                sub(/-[0-9]+$/, "", candidate)
                if (candidate == cpv) found=1
            }
        }
        END { exit !found }
    ' "$work/emerge.log"
}
if ! merged_binpkg "$new_product" || ! merged_binpkg "$new_kernel_cpv"; then
    echo 'Portage did not report binary merges for both planned packages' >&2
    exit 1
fi
[[ $(guest 'portageq best_version / net-firewall/patronus') == "$new_product" ]]
check '@world merged both planned binaries'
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
diff -u "$work/before" "$work/upgraded" || {
    echo 'Routing or firewall state differs after the update reboot' >&2
    exit 1
}
check "reboot into $new_kernel preserved $init services, routing and firewall"

guest "horcrux-be rollback '${old_be##*/}@upgrade-proof'"
reboot_guest
[[ $(guest uname -r) == "$old_kernel" ]]
[[ $(guest 'portageq best_version / net-firewall/patronus') == "$old_product" ]]
[[ $(guest 'findmnt -n -o SOURCE /') != "$old_be" ]]
capture "$work/rolled-back"
diff -u "$work/before" "$work/rolled-back" || {
    echo 'Routing or firewall state differs after the rollback reboot' >&2
    exit 1
}
check "rollback boot recovered $old_product and $old_kernel with services, routing and firewall intact"
