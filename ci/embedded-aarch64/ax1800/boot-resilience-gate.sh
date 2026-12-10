#!/bin/bash
# boot-resilience-gate.sh <openrc|systemd> <image-dir> [scenario ...]: the AP's boot with the router dead, slow or late (tests/boot-resilience).
# Two units boot at the same moment from the gate's test root on one virtual L2 hub with an emulated router; ssh and both Wi-Fi bands must be up
# within 60 s of power-on whatever the router/DHCP/peer does, the units must stay reachable on their fallback addresses for as long as the
# router is gone and take the network by themselves when it returns; power cuts and damaged settings files must not change that.
# Env as for qemu-gate.sh: VIRT_KERNEL, UNIT_DIR (ci_ed25519), RESULTS (default /out/resilience-<init>); GATE_ROOT_IMG = a prepared test root.
# OpenRC is the AP image's init; the systemd variant is not exercised (its fixture would need a unit): it says so and passes.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
INIT=${1:?usage: boot-resilience-gate.sh <openrc|systemd> <image-dir> [scenario ...]}; I=$(readlink -f "${2:?image dir}"); shift 2
RES=${RESULTS:-/out/resilience-$INIT}; mkdir -p "$RES"
[ "$INIT" = openrc ] || { echo "SKIP: the boot-resilience scenarios run the OpenRC image (the AP's init); $INIT not exercised" | tee "$RES/results.txt"; echo "FAILED: none" >> "$RES/results.txt"; exit 0; }
W=$(mktemp -d "${TMPDIR:-/tmp}/ax-resil.XXXX"); trap 'rm -rf "$W"' EXIT
if [ -n "${GATE_ROOT_IMG:-}" ]; then cp "$GATE_ROOT_IMG" "$W/root.img"
else VIRT_KERNEL=${VIRT_KERNEL:?} UNIT_DIR=${UNIT_DIR:?} RESULTS="$W/prep" GATE_PREP_ONLY="$W/root.img" bash "$HERE/qemu-gate.sh" "$INIT" "$I" >/dev/null || { echo "test root preparation failed"; exit 1; }
fi
python3 -I "$HERE/tests/boot-resilience/boot_resilience.py" "$W/root.img" "${VIRT_KERNEL:?}" "${UNIT_DIR:?}/ci_ed25519" "$RES" "$@"
