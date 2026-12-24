#!/usr/bin/env bash
set -euo pipefail
umask 077
work=$1
init=$2
port=$3
key=$4
repo=$(cd "$(dirname "$0")/../.." && pwd)
check() { printf 'CHECK %s\n' "$*"; }
exec </dev/null   # a caller that feeds the guest a script redirects explicitly
ssh_guest() { # ssh with the test key; stdin is passed through
    ssh -q -i "$key" -p "$port" -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o ConnectTimeout=4 -o BatchMode=yes root@127.0.0.1 "$@"
}
guest_once() { ssh_guest "$@"; }
# Under load (the KVM hosts run at load 20-30) a connection attempt can time out although the guest is fine: ssh exits
# 255 then, so only that exit code is retried. The command's own stdin is kept and replayed.
guest() {
    local in rc=0 try
    in=$(mktemp)
    cat > "$in"
    for try in 1 2 3 4 5 6 7 8; do
        rc=0
        ssh_guest "$@" < "$in" || rc=$?
        [[ $rc -ne 255 ]] && break
        sleep 4
    done
    rm -f "$in"
    return "$rc"
}
boot_id() { guest_once cat /proc/sys/kernel/random/boot_id; }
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
    guest_once reboot || true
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
settings() {
    local target=$1
    guest bash -s < "$repo/ci/upgrade-path/settings-state.sh" > "$target"
}
same_settings() { # LABEL FILE
    diff -u "$work/before.settings" "$2" || {
        echo "Saved settings differ from the baseline after $1" >&2; return 1
    }
}

wait_boot
# Real saved data in the baseline: an admin-edited patronus.toml, a rule, a route and a setting in the config store.
guest bash -s < "$repo/ci/upgrade-path/seed-settings.sh"
guest 'sync'
settings "$work/before.settings"
grep -q 'upgrade-qa-block' "$work/before.settings"
grep -q 'hostname = "upgrade-qa-gw"' "$work/before.settings"
check 'baseline saved an admin-edited patronus.toml, a firewall rule, a static route and a store setting'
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
# BINHOST LAG vs REAL FAILURE. The overlay is synced the moment overlay-sync publishes it, the binhost gains its binary
# hours later. While it lags, Portage plans a SOURCE build ([ebuild ...]) of the newest Patronus package, which no user
# on the binhost-only path should be compared against. That is a timing state, not an update defect: mask only the
# versions above the newest PUBLISHED binary, record it as a note, and prove the update to what is really published.
# Anything else (blockers, no newer binary at all, a service that fails after the update) stays a failure.
lag_note=
while read -r cp <&3; do
    [[ -n $cp ]] || continue
    published=$(guest "NOCOLOR=true emerge --color=n --pretend --nodeps --update --usepkgonly --getbinpkgonly $cp 2>/dev/null" |
        awk -v atom="$cp" '/^\[binary / { for (i = 1; i <= NF; i++) if (index($i, atom "-") == 1 && substr($i, length(atom) + 2, 1) ~ /[0-9]/) { c = $i; sub(/:.*/, "", c); sub(/-[0-9]+$/, "", c); print c; exit } }')
    [[ -n $published ]] || published=$(guest "portageq best_version / $cp")
    [[ -n $published ]] || continue
    guest "mkdir -p /etc/portage/package.mask && printf '>%s\n' '$published' >> /etc/portage/package.mask/upgrade-qa-binhost-lag"
    lag_note="$lag_note ${published} (binhost lags the overlay)"
done 3< <(sed -nE 's/^\[ebuild[^]]*\] +(net-firewall\/patronus[a-z-]*)-[0-9][^ ]*::patronus.*/\1/p' "$work/plan.log")
if [[ -n $lag_note ]]; then
    echo "::notice::binhost lag, updating to the newest published binaries:$lag_note"
    guest 'NOCOLOR=true emerge --color=n --pretend --verbose --update --deep --newuse --with-bdeps=y --getbinpkg @world' \
        > "$work/plan.log" 2>&1
    ! grep -Eq '\[blocks|masked or don.t exist|changes are necessary' "$work/plan.log" || {
        echo '@world requires manual package resolution after masking unpublished versions' >&2; exit 1;
    }
fi
planned_binpkg() {
    local atom=$1 previous=$2
    awk -v atom="$atom" -v previous="$previous" '
        /^\[binary / {
            for (i = 1; i <= NF; i++) {
                if (index($i, atom "-") != 1) continue
                # net-firewall/patronus- also starts net-firewall/patronus-motd-...: after the atom comes a version
                if (substr($i, length(atom) + 2, 1) !~ /[0-9]/) continue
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
[[ -n $new_product && $new_product != "$old_product" ]] || {
    echo "Expected a newer Patronus binpkg in the @world plan${lag_note:+ (the binhost only has$lag_note, no newer than the baseline: nothing to update to)}" >&2
    exit 1
}
# A newer distribution kernel exists only when Gentoo shipped one since the baseline image: when it did, the update must
# install it and boot it; when it did not, the same kernel boots again and the product update alone is what is proven.
if [[ -z $new_kernel ]]; then
    new_kernel=$old_kernel
    new_kernel_cpv=
    kernel_note="kernel $old_kernel unchanged (no newer one on the binhost)"
else
    kernel_note="kernel $new_kernel"
fi
guest 'grep -ilE "^verify-signature[[:space:]]*=[[:space:]]*true" /etc/portage/binrepos.conf/* >/dev/null'
check "binary update planned for $new_product, $kernel_note${lag_note:+, binhost lagging the overlay so newer unpublished versions were held back}"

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
if ! merged_binpkg "$new_product" || { [[ -n $new_kernel_cpv ]] && ! merged_binpkg "$new_kernel_cpv"; }; then
    echo 'Portage did not report binary merges for the planned packages' >&2
    exit 1
fi
[[ $(guest 'portageq best_version / net-firewall/patronus') == "$new_product" ]]
check '@world merged the planned binaries'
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
settings "$work/upgraded.settings"
same_settings 'the update reboot' "$work/upgraded.settings"
check "reboot into $new_kernel preserved $init services, routing and firewall"
check 'saved settings (patronus.toml edits and comment, store rule, route and setting) survived the update, no unmerged ._cfg file'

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
settings "$work/rolled-back.settings"
same_settings 'the rollback reboot' "$work/rolled-back.settings"
check "rollback boot recovered $old_product and $old_kernel with services, routing and firewall intact"

# ---- A FAILED update: the product update is merged, then a package fails after it damaged the system. ---------------
# Nothing is told to snapshot here: the Portage hook of the image takes the pre-upgrade boot-environment snapshot itself
# (horcrux-be auto-snapshot at the first package setup of an emerge run), and `horcrux-be rollback` with no argument
# returns to it, which is what a user does.
fault_be=$(guest 'findmnt -n -o SOURCE /')
guest bash -s < "$repo/ci/upgrade-path/fault-overlay.sh"
# The product package and its dependencies come from the binhost like in the real update; the failing package is merged after
# them. (The full @world update is the previous scenario's job: it compiles kernel modules and takes half an hour.)
if guest 'NOCOLOR=true emerge --color=n --update --newuse --with-bdeps=y --getbinpkg net-firewall/patronus app-misc/upgrade-qa-fault' \
        > "$work/fault-emerge.log" 2>&1; then
    echo 'The injected failing update did not fail' >&2; exit 1
fi
grep -q 'injected failure' "$work/fault-emerge.log" || { echo 'emerge failed, but not at the injected package' >&2; exit 1; }
damaged=$(guest 'grep -c BROKEN-BY-UPDATE /etc/patronus/patronus.toml; nft list ruleset | grep -c "upgrade-qa saved rule" || true; ip route show 192.0.2.0/24 | wc -l' | tr '\n' ' ')
[[ $damaged == '1 0 0 ' ]] || { echo "The failed update did not leave the expected damage: $damaged" >&2; exit 1; }
partial=$(guest 'portageq best_version / net-firewall/patronus')
check "failed update left the box damaged (settings overwritten, saved rule and route gone; product now $partial)"
guest 'horcrux-be list; zfs list -H -t snapshot -o name -r rpool/ROOT' > "$work/fault-snapshots.log"
grep -Eq '@pre-upgrade-[0-9]{8}-[0-9]{6}$' "$work/fault-snapshots.log" || {
    echo 'The Portage hook took no pre-upgrade snapshot before the failing update' >&2; exit 1; }
guest 'horcrux-be rollback' > "$work/fault-rollback.log" 2>&1
reboot_guest
[[ $(guest uname -r) == "$old_kernel" ]]
[[ $(guest 'portageq best_version / net-firewall/patronus') == "$old_product" ]]
[[ $(guest 'findmnt -n -o SOURCE /') != "$fault_be" ]]
leftover=$(guest 'ls /usr/share/upgrade-qa 2>/dev/null; qlist -I app-misc/upgrade-qa-fault' || true)
[[ -z $leftover ]] || { echo "The failed update package is still installed after the rollback: $leftover" >&2; exit 1; }
capture "$work/fault-rolled-back"
diff -u "$work/before" "$work/fault-rolled-back" || {
    echo 'Routing or firewall state differs after rolling back the failed update' >&2
    exit 1
}
settings "$work/fault-rolled-back.settings"
same_settings 'rolling back the failed update' "$work/fault-rolled-back.settings"
check "failed update rolled back: $old_product and $old_kernel booted again, settings, services, routing and firewall as before the update"
