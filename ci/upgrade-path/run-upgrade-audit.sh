#!/usr/bin/env bash
# Run with a checksum-verified ISO on an x86-64 KVM host.
set -euo pipefail
umask 077
iso=$(realpath "${1:?usage: run-upgrade-audit.sh VERIFIED_ISO WORKDIR}")
mkdir -p "${2:?usage: run-upgrade-audit.sh VERIFIED_ISO WORKDIR}"
work=$(realpath "$2")
init=${INIT_MODE:-openrc}
case $init in openrc|systemd) ;; *) echo "Set INIT_MODE to openrc or systemd" >&2; exit 2 ;; esac
if [[ -e $work/install ]]; then
    echo "Use a fresh work directory" >&2
    exit 1
fi
printf 'Baseline ISO SHA256 %s\n' "$(sha256sum "$iso" | cut -d' ' -f1)"
exit_code=0
python3 "$(dirname "$0")/installer-proof.py" "$iso" "$work" "$init" "${MEM:-5120}" \
    > "$work/install.log" 2>&1 || exit_code=$?
if [[ -f $work/checks.log ]]; then
    while IFS= read -r check_line; do
        case "$check_line" in CHECK\ *) printf '%s\n' "$check_line" ;; esac
    done < "$work/checks.log"
fi
if (( exit_code != 0 )); then
    echo "Upgrade proof failed. Installer and Portage logs are in $work; their tails follow." >&2
    for f in "$work"/state-diff.*; do
        [[ -s $f ]] || continue
        f=${f##*/}
        printf '::group::%s\n' "$f" >&2
        cat "$work/$f" >&2
        printf '::endgroup::\n' >&2
    done
    # update-guest.sh prints its state diffs (routing, firewall, settings) to checks.log next to the CHECK lines
    if [[ -f $work/checks.log ]]; then
        printf '::group::state differences and notes from checks.log\n' >&2
        sed -n '/^CHECK /!p' "$work/checks.log" | tail -n 120 >&2
        printf '::endgroup::\n' >&2
    fi
    for f in install.log sync.log plan.log emerge.log fault-emerge.log; do
        [[ -s $work/$f ]] || continue
        printf '::group::%s (last 60 lines)\n' "$f" >&2
        tail -n 60 "$work/$f" >&2
        printf '::endgroup::\n' >&2
    done
fi
exit "$exit_code"
