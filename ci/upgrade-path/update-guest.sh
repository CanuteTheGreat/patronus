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
    local target=$1 attempt err="$1.err" first="$1.err.first"
    rm -f "$err" "$first"
    for attempt in $(seq 1 60); do
        # guest-state.sh names the failing command on stderr; keep the first and the last attempt, not 60 copies of the same line
        if guest bash -s -- "$init" < "$repo/ci/upgrade-path/guest-state.sh" > "$target" 2> "$err"; then
            rm -f "$err" "$first"
            return 0
        fi
        [[ -e $first ]] || cp "$err" "$first"
        sleep 3
    done
    echo "Guest services, routing or firewall did not reach a healthy state (60 attempts, 3 s apart)" >&2
    printf '::group::why the guest state could not be read (first attempt, then the last one)\n' >&2
    tail -n 20 "$first" >&2; echo "-- last attempt --" >&2; tail -n 20 "$err" >&2
    printf '::endgroup::\n' >&2
    local ev
    ev=$(guest_failure_evidence) || true
    printf '%s\n' "$ev" >> "$work/guest-evidence.log"
    printf '::group::guest evidence at the failure (services, addresses, routes, WAN client log)\n%s\n::endgroup::\n' "$ev" >&2
    return 1
}
# What a person would look at first when the guest does not become healthy: failed units, the web login, addresses, routes, the WAN
# DHCP client and the product services' own logs. Never fails (the caller reports the failure itself).
guest_failure_evidence() {
    guest bash -s -- "$init" <<'GUEST' 2>&1 || true
init=$1
echo "uptime: $(cut -d' ' -f1 /proc/uptime) s; $(uname -r)"
if [ "$init" = systemd ]; then
    systemctl --failed --no-pager --plain 2>&1 | head -n 20
    for u in patronus-firewall patronus-services patronus-applyd patronus-web dhcpcd systemd-networkd; do printf '%s: ' "$u"; systemctl is-active "$u" 2>&1; done
else
    rc-status --crashed 2>&1 | head -n 20
    for u in patronus-firewall patronus-services patronus-applyd patronus-web dhcpcd; do printf '%s: ' "$u"; rc-service "$u" status 2>&1 | tail -n 1; done
fi
ip -br addr 2>&1; ip -4 route 2>&1; ip -6 route 2>&1 | head -n 20
echo "--- dhcpcd state"; if [ "$init" = systemd ]; then systemctl status dhcpcd --no-pager -n 30 2>&1 | tail -n 40; fi
dhcpcd -U "$(ip -4 route show proto dhcp | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)" 2>&1 | head -n 30
echo "--- seed apply / track logs"; tail -n 30 /tmp/seed-apply.log /tmp/seed-track.log 2>&1
printf 'login: '; curl -ksS --max-time 5 -o /dev/null -w '%{http_code}\n' https://127.0.0.1/login 2>&1
if [ "$init" = systemd ]; then
    journalctl -b --no-pager -o short-monotonic -u dhcpcd -u patronus-firewall -u patronus-services -u patronus-applyd -n 80 2>&1
else
    tail -n 80 /var/log/messages 2>&1; tail -n 40 /var/log/dhcpcd.log 2>&1
fi
GUEST
}
# Evidence about the addresses and the network manager of the guest, printed when a fingerprint really differs.
guest_net_evidence() {
    guest bash -s <<'GUEST' 2>&1 || true
echo "uptime: $(cut -d' ' -f1 /proc/uptime) s"
ip -6 addr show
for k in all default; do echo "net.ipv6.conf.$k.addr_gen_mode=$(sysctl -n net.ipv6.conf.$k.addr_gen_mode 2>&1)"; done
for d in /sys/class/net/*; do n=${d##*/}; echo "net.ipv6.conf.$n.addr_gen_mode=$(cat /proc/sys/net/ipv6/conf/$n/addr_gen_mode 2>&1)"; done
grep -rH -i -E 'addr_gen|AddressGenerationMode|stable-privacy' /etc/sysctl.conf /etc/sysctl.d /usr/lib/sysctl.d /etc/systemd/network /usr/lib/systemd/network /etc/patronus 2>/dev/null
journalctl -b --no-pager -o short-monotonic 2>/dev/null | grep -i -E 'networkd|addr_gen|link.?local|patronus-(firewall|services|applyd)|dhcpcd' | tail -60
GUEST
}
# capture_settled LABEL TARGET: take the routing and firewall fingerprint again and again until it equals the saved one. A
# fingerprint that is still moving is not judged (services, DHCP and router advertisements of a fresh boot settle by themselves,
# seconds to minutes after SSH answers). There is NO fixed time limit: the wait ends when the state equals the baseline, or when it
# has stopped changing (STALL identical fingerprints in a row, ~1 min), which is a real difference and is printed.
STALL=${UPGRADE_SETTLE_STALL:-20}
capture_settled() {
    local label=$1 target=$2 same=0 polls=0 changes=0
    local probe="$target.probe"
    : > "$probe"
    while :; do
        capture "$target.next"
        polls=$((polls + 1))
        if cmp -s "$work/before" "$target.next"; then
            mv "$target.next" "$target"
            check "state after $label equals the saved one (settled after $polls capture(s), $changes change(s))"
            return 0
        fi
        if cmp -s "$probe" "$target.next"; then
            same=$((same + 1))
        else
            same=0; changes=$((changes + 1))
            echo "state after $label still differs from the saved one and is moving (capture $polls)" >&2
            cp "$target.next" "$probe"
        fi
        if (( same >= STALL )); then
            mv "$target.next" "$target"
            echo "state after $label stopped changing ($STALL identical captures) and still differs: not a timing effect" >&2
            { printf '::group::guest network evidence after %s\n' "$label"; guest_net_evidence; printf '::endgroup::\n'; } >&2
            return 0   # the caller prints the exact difference and fails
        fi
        sleep 3
    done
}
settings() {
    local target=$1
    guest bash -s < "$repo/ci/upgrade-path/settings-state.sh" > "$target"
}
# state_diff LABEL BEFORE AFTER: the routing and firewall fingerprints must be equal. When they are not, the exact difference is
# printed to the job log (stderr), not left in a captured file, and kept in $work/state-diff.<label>.
state_diff() {
    local label=$1 want=$2 got=$3 out
    out="$work/state-diff.${label// /-}"
    diff -u "$want" "$got" > "$out" && { rm -f "$out"; return 0; }
    {
        printf '::group::Routing or firewall state differs after %s (- saved before the update, + found now)\n' "$label"
        cat "$out"
        printf '::endgroup::\n'
    } >&2
    return 1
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
grep -q '^update.channel=daily$' "$work/before.settings"
check 'baseline saved an admin-edited patronus.toml, a firewall rule, a static route and a store setting'
capture "$work/before"
guest 'nft -s list table inet patronus' > "$work/before.nft"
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
    # The job log keeps only the last 60 lines of this script's stderr: keep the dump short and put the cause last.
    {
        echo '== track files that mask or unmask (comments dropped):'
        guest 'cd /etc/portage && grep -H -v -e "^#" -e "^$" package.mask/patronus-* package.unmask/patronus-* 2>/dev/null | cut -c1-160 | head -20; echo "== Portage on the atom:"; NOCOLOR=true emerge --color=n -pv --nodeps net-firewall/patronus 2>&1 | grep -v "^$" | tail -14' 2>&1
    } >&2
    echo '@world requires manual package resolution' >&2; exit 1;
}
# BINHOST LAG vs REAL FAILURE. The overlay is synced the moment overlay-sync publishes it, the binhost gains its binary
# hours later. While it lags, Portage plans a SOURCE build ([ebuild ...]) of the newest Patronus package, which no user
# on the binhost-only path should be compared against. That is a timing state, not an update defect: mask only the
# versions above the newest PUBLISHED binary, record it as a note, and prove the update to what is really published.
# Anything else (blockers, no newer binary at all, a service that fails after the update) stays a failure.
lag_note=
lag_masks=
while read -r cp <&3; do
    [[ -n $cp ]] || continue
    published=$(guest "NOCOLOR=true emerge --color=n --pretend --nodeps --update --usepkgonly --getbinpkgonly $cp 2>/dev/null" |
        awk -v atom="$cp" '/^\[binary / { for (i = 1; i <= NF; i++) if (index($i, atom "-") == 1 && substr($i, length(atom) + 2, 1) ~ /[0-9]/) { c = $i; sub(/:.*/, "", c); sub(/-[0-9]+$/, "", c); print c; exit } }')
    [[ -n $published ]] || published=$(guest "portageq best_version / $cp")
    [[ -n $published ]] || continue
    guest "mkdir -p /etc/portage/package.mask && printf '>%s\n' '$published' >> /etc/portage/package.mask/upgrade-qa-binhost-lag"
    lag_note="$lag_note ${published} (binhost lags the overlay)"
    lag_masks="$lag_masks>${published}"$'\n'
done 3< <(sed -nE 's/^\[ebuild[^]]*\] +(net-firewall\/patronus[a-z-]*)-[0-9][^ ]*::patronus.*/\1/p' "$work/plan.log")
# The same lag exists for ::gentoo: the guest's tree is newer than the official binhost (vim bumps daily, the binhost builds
# weekly), so Portage plans [ebuild U] of a version with no binary yet (run 12885: vim 9.2.1616 vs published 9.2.1342). A plain
# update gets the published binary until the binhost catches up; mask only versions ABOVE the newest published binary (or above
# the installed one when no binary exists), and note it. A package with NO published binary and nothing installed stays a failure.
gentoo_lag=
while read -r cp <&3; do
    [[ -n $cp ]] || continue
    published=$(guest "NOCOLOR=true emerge --color=n --pretend --nodeps --update --usepkgonly --getbinpkgonly $cp 2>/dev/null" |
        awk -v atom="$cp" '/^\[binary / { for (i = 1; i <= NF; i++) if (index($i, atom "-") == 1 && substr($i, length(atom) + 2, 1) ~ /[0-9]/) { c = $i; sub(/:.*/, "", c); sub(/-[0-9]+$/, "", c); print c; exit } }')
    [[ -n $published ]] || published=$(guest "portageq best_version / $cp")
    [[ -n $published ]] || continue
    guest "mkdir -p /etc/portage/package.mask && printf '>%s\n' '$published' >> /etc/portage/package.mask/upgrade-qa-binhost-lag"
    gentoo_lag="$gentoo_lag ${published}"
    lag_masks="$lag_masks>${published}"$'\n'
done 3< <(sed -nE 's/^\[ebuild +[NU][^]]*\] +([a-z0-9-]+\/[A-Za-z0-9_+-]+)-[0-9][^ ]*::gentoo .*/\1/p' "$work/plan.log")
if [[ -n $gentoo_lag ]]; then
    echo "::notice::binhost lag for ::gentoo (tree newer than the binhost), updating to the newest published binaries:$gentoo_lag"
fi
if [[ -n $lag_note || -n $gentoo_lag ]]; then
    [[ -z $lag_note ]] || echo "::notice::binhost lag, updating to the newest published binaries:$lag_note"
    guest 'NOCOLOR=true emerge --color=n --pretend --verbose --update --deep --newuse --with-bdeps=y --getbinpkg @world' \
        > "$work/plan.log" 2>&1
    ! grep -Eq '\[blocks|masked or don.t exist|changes are necessary' "$work/plan.log" || {
        echo '@world requires manual package resolution after masking unpublished versions' >&2; exit 1;
    }
fi
# the shared plain-update check (ci/plain-update-check.py, vendored from the binhost repo): this is the plan a user's `emerge -uUND @world` shows, so a compile of ::gentoo
# that ci/plain-update-allow.txt does not name (with a reason and a date) is red here, whatever else the update does well (2026-12-28).
python3 -I "$repo/ci/plain-update-check.py" "$work/plan.log" --allow "$repo/ci/plain-update-allow.txt" --ignore-repo patronus --ignore-repo patronus-image --ignore-bin >&2 || {
    echo 'the plain update plans a source build the allow list does not name' >&2; exit 1;
}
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
# The update keeps a binary package of the version it replaces: that is the way back by `emerge --usepkgonly`. The phase that does it
# belongs to the NEW package (pkg_setup of what is being merged), so it is required of every published binary that carries the
# fix (marker comment in its ebuild); an older published binary is reported, not failed (the binhost serves it until the next build).
old_pv=${old_product#net-firewall/patronus-}
if guest "grep -q 'rollback-package-kept' /var/db/pkg/${new_product}/*.ebuild"; then
    kept=$(guest "ls /var/cache/binpkgs/net-firewall/patronus/ 2>&1" || true)
    case $kept in
        *"patronus-${old_pv}"*) ;;
        *) echo "The update did not keep a rollback binary package of ${old_product}; PKGDIR has: ${kept:-nothing}" >&2
           grep -h 'could not keep' "$work/emerge.log" >&2 || true
           exit 1 ;;
    esac
    ! grep -q 'could not keep a rollback' "$work/emerge.log" || { echo 'emerge warned: could not keep a rollback binary package' >&2; exit 1; }
    check "rollback binary package of $old_product kept by the update ($(printf '%s' "$kept" | tr '\n' ' '))"
else
    echo "::notice::the published $new_product predates the rollback-package fix; the kept package is not required of it"
    ! grep -q 'could not keep a rollback' "$work/emerge.log" || echo "::warning::$(grep -h -m1 'could not keep a rollback' "$work/emerge.log")"
fi
# Portage must not complain about its own repository configuration after the update (repos.conf naming a directory that does not exist)
repo_warn=$(guest 'portageq get_repos / 2>&1 >/dev/null; emerge --info 2>&1 >/dev/null' || true)
[[ $repo_warn != *"nonexistent directory"* ]] || { echo "Portage warns about repos.conf after the update: $repo_warn" >&2; exit 1; }
check 'Portage repository configuration is clean after the update (no nonexistent repos.conf location)'
guest bash -s -- "$new_kernel" "$old_kernel" <<'GUEST'
set -eu
rc=0
for kernel in "$@"; do
    test -s "/boot/vmlinuz-$kernel" || { echo "missing or empty /boot/vmlinuz-$kernel" >&2; rc=1; }
    test -s "/boot/initramfs-$kernel.img" || { echo "missing or empty /boot/initramfs-$kernel.img" >&2; rc=1; }
    grep -Fq "$kernel" /boot/grub/grub.cfg || { echo "grub.cfg does not mention $kernel" >&2; rc=1; }
done
if [ "$rc" != 0 ]; then ls -l /boot /boot/grub >&2 || true; grep -n 'menuentry\|linux ' /boot/grub/grub.cfg >&2 || true; fi
exit "$rc"
GUEST
check 'installkernel and GRUB retained a bootable pair for both kernels'

reboot_guest
[[ $(guest uname -r) == "$new_kernel" ]]
[[ $(guest 'portageq best_version / net-firewall/patronus') == "$new_product" ]]
capture_settled 'the update reboot' "$work/upgraded"
# The NEW product renders the ruleset, so its text may legitimately differ from the old product's (the firewall renderer changes
# between releases; the rollback comparisons below stay byte-exact because the OLD product renders again there). Routing, rules and
# everything else stay exact. A ruleset-only difference is accepted only when the admin's saved rule is still in the new ruleset
# exactly as before, and the whole difference is printed.
if ! state_diff 'the update reboot' "$work/before" "$work/upgraded"; then
    if diff -q <(sed '$d' "$work/before") <(sed '$d' "$work/upgraded") >/dev/null; then
        guest 'nft -s list table inet patronus' > "$work/upgraded.nft"
        # the new renderer adds per-rule counters and a #rN id to the comment: the rule itself (match, verdict, comment text) must be equal
        rule_of() { grep 'upgrade-qa' "$1" | sed -E 's/ counter / /; s/ #r[0-9]+"/"/' || true; }
        old_rule=$(rule_of "$work/before.nft")
        new_rule=$(rule_of "$work/upgraded.nft")
        [[ -n $old_rule && $old_rule == "$new_rule" ]] || {
            echo 'The saved firewall rule is missing or changed in the ruleset rendered by the new product' >&2
            diff -u "$work/before.nft" "$work/upgraded.nft" >&2 || true
            exit 1
        }
        printf '::group::ruleset rendered by the new product differs from the old one (saved rule identical)\n' >&2
        diff -u "$work/before.nft" "$work/upgraded.nft" >&2 || true
        printf '::endgroup::\n' >&2
        ruleset_note=', the ruleset text changed with the new product renderer but the saved rule is identical'
    else
        echo 'Routing or firewall state differs after the update reboot' >&2
        exit 1
    fi
fi
settings "$work/upgraded.settings"
same_settings 'the update reboot' "$work/upgraded.settings"
check "reboot into $new_kernel preserved $init services, routing and firewall${ruleset_note:-}"
check 'saved settings (patronus.toml edits and comment, store rule, route and setting) survived the update, no unmerged ._cfg file'

guest "horcrux-be rollback '${old_be##*/}@upgrade-proof'"
reboot_guest
[[ $(guest uname -r) == "$old_kernel" ]]
[[ $(guest 'portageq best_version / net-firewall/patronus') == "$old_product" ]]
[[ $(guest 'findmnt -n -o SOURCE /') != "$old_be" ]]
capture_settled 'the rollback reboot' "$work/rolled-back"
state_diff 'the rollback reboot' "$work/before" "$work/rolled-back" || {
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
# The rollback reboot above restored the pre-update boot environment, and the binhost-lag mask lived in it: put it back, or the
# failing-update emerge selects the newest unpublished overlay ebuild (no binary yet, built from source with the default USE,
# which fails REQUIRED_USE) instead of the published one and dies before the injected package.
if [[ -n $lag_masks ]]; then
    guest "mkdir -p /etc/portage/package.mask && cat > /etc/portage/package.mask/upgrade-qa-binhost-lag" <<< "${lag_masks%$'\n'}"
fi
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
capture_settled 'rolling back the failed update' "$work/fault-rolled-back"
state_diff 'rolling back the failed update' "$work/before" "$work/fault-rolled-back" || {
    echo 'Routing or firewall state differs after rolling back the failed update' >&2
    exit 1
}
settings "$work/fault-rolled-back.settings"
same_settings 'rolling back the failed update' "$work/fault-rolled-back.settings"
check "failed update rolled back: $old_product and $old_kernel booted again, settings, services, routing and firewall as before the update"
