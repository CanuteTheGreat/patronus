#!/bin/bash
# How often does a scheduler stall long enough to cause a needless takeover (design-v2.md section 3, PM decision D2)?
#
#   ci/habench/advert-campaign.sh PATRONUS_CLI_BINARY [SECONDS_PER_RUN] [REPS]  > advert-campaign.tsv
#
# Runs `patronus ha-identity calibrate` in Docker containers pinned to CPUs 6 and 7 ONLY (the rule for artificial load on shared
# build hosts: never anywhere else, never on rw-man-06). Each cell is a different machine:
#   fast-idle          no limit, no competing load                    (a fast host with nothing else running)
#   vm-host-2x, 4x     no limit, 4 or 8 busy loops on the 2 CPUs     (a loaded VM host: runnable threads waiting for a CPU)
#   ax1800-*           --cpus=Q with 0 or 1 busy loop in the same cgroup. A GL-iNet AX1800 (quad Cortex-A53, 1.2 GHz) does roughly a
#                      sixth of the work of one core of the lab hosts, so its router gets about 0.17..0.5 of a core-equivalent; the CFS
#                      quota (100 ms period) makes a thread wait out the rest of the period once the quota is used up. That is
#                      emulation of the SPEED, not of the A53's interrupt or timer behaviour: it is an upper bound for a quota-bound
#                      router and says nothing about hardware faults.
# The line per run: cell, run, host loadavg at the start, then the calibrate summary (stalls over 100 ms and over 250 ms are the
# ones that matter at the 100 ms advert: it survives a master stall of about 250 ms).
set -euo pipefail
BIN=${1:?usage: advert-campaign.sh PATRONUS_CLI_BINARY [SECONDS] [REPS]}
SECS=${2:-60}
REPS=${3:-3}
IMAGE=${CAMPAIGN_IMAGE:-rust:1.100-bookworm}
[[ -x $BIN ]] || { echo "no binary $BIN" >&2; exit 2; }
BIN=$(readlink -f "$BIN")
NAME=advert-campaign-$$
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT

# CELL CPUS_FLAG HOGS
cells=(
    "fast-idle|--cpus=2|0"
    "vm-host-2x|--cpus=2|4"
    "vm-host-4x|--cpus=2|8"
    "ax1800-0.50-idle|--cpus=0.5|0"
    "ax1800-0.50-1hog|--cpus=0.5|1"
    "ax1800-0.25-idle|--cpus=0.25|0"
    "ax1800-0.25-1hog|--cpus=0.25|1"
)
printf 'cell\trun\tloadavg\tsummary\n'
for c in "${cells[@]}"; do
    IFS='|' read -r cell cpus hogs <<<"$c"
    for r in $(seq 1 "$REPS"); do
        load=$(cut -d' ' -f1 /proc/loadavg)
        out=$(docker run --rm --name "$NAME" --cpuset-cpus=6,7 "$cpus" --memory=256m \
            -v "$BIN:/patronus:ro" "$IMAGE" bash -c "
                for i in \$(seq 1 $hogs); do ( while :; do :; done ) & done
                /patronus ha-identity calibrate --seconds $SECS | head -1
                kill \$(jobs -p) 2>/dev/null || true")
        printf '%s\t%s\t%s\t%s\n' "$cell" "$r" "$load" "$out"
    done
done
