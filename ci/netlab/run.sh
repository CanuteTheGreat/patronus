#!/usr/bin/env bash
# Netlab: prove kernel state, not just API answers. Builds the SHIPPED
# binaries (patronus-cli as `patronus`, patronus-web), then runs every
# ci/netlab/lane-*.sh inside ONE capped sibling container that builds its own
# network namespaces + veth pairs (`ip netns` needs CAP_SYS_ADMIN; writable
# /proc/sys needs systempaths=unconfined; the container is still capped and
# not --privileged).
#
# Every selected scenario runs even if an earlier one failed; the summary at
# the end lists all failures and the exit code is 1 if there was any.
#
# Usage: ci/netlab/run.sh [scenario ...]
#   default: every lane-*.sh, journey-*.sh, failure-*.sh and upgrade-*.sh.
#   Scenarios source ci/netlab/lib.sh (topology + traffic/kernel assertions).
# NETLAB_DOCKER_ARGS: extra `docker create` options for the lab container (ci/netlab/repeat-under-load.sh pins it
# with --cpuset-cpus). Unset in CI.
# Env passed into the container: NETLAB_POWER_CUTS (rounds of
# failure-power-cut.sh). PATRONUS_OLD_DIR=<dir with patronus +
# patronus-web of the previous release> enables the previous-release half of
# upgrade-store.sh (the nightly builds them).
#
# Same sibling-container pattern as ci/privileged-tests.sh: the Forgejo
# runner drops --cap-add from the job container, so the job builds and a
# docker sibling with real capabilities runs the tests.
set -euo pipefail
cd "$(dirname "$0")/../.."

IMAGE=${NETLAB_IMAGE:-catthehacker/ubuntu:act-latest}
# The name must be unique on the DOCKER HOST, not in this job: $$ is a PID inside the job container (a few hundred, the same number in two jobs), and the
# shards of one run run side by side on one host. Two shards named netlab-<run>-238 killed each other (2026-12-29, rw-man-03, runs 67884 and 67907): the
# second job's `docker create` hit the name of the first job's running lab, its `docker rm -fv "$C"` after that failed create removed the running lab
# (exit 137, "killed from outside"), and its own cleanup (`docker rm` of every container named ^/$CBASE-) removed the rerun the same way.
# lan-services.sh has had its random suffix for the same reason.
CBASE=netlab-${GITHUB_RUN_ID:-local}-$$-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
C=$CBASE
OUT=$(mktemp -d)
LOG=$(mktemp)   # what the lab container printed, to name the reason of a non-zero exit when no scenario failed (run-exit-reason.sh)
cleanup() { docker rm -fv "$C" "$CBASE" $(docker ps -aq --filter "name=^/${CBASE}-" 2>/dev/null) >/dev/null 2>&1 || true; rm -rf "$OUT" "$LOG"; }
trap cleanup EXIT
# never end without a word (2026-12-28, Netlab shard 6/6: a container name still taken after `docker rm` ended run.sh under set -e after
# "all checks passed" of the previous test, with no summary and no FAILED line): name the line that stopped the script.
trap 'echo "##### FAILED: ci/netlab/run.sh stopped at line $LINENO (exit $?) before its summary: $BASH_COMMAND"' ERR

if [ $# -eq 0 ]; then
  # lanes J (feature pages) and K (SD-WAN edge) run as their own CI job
  # (netlab-features, `run.sh ci/netlab/lane-j-*.sh ci/netlab/lane-k-*.sh`);
  # NETLAB_ALL=1 puts them back into the default set for a full local run.
  set -- ci/netlab/lane-*.sh ci/netlab/journey-*.sh ci/netlab/failure-*.sh ci/netlab/upgrade-*.sh
  if [ -z "${NETLAB_ALL:-}" ]; then
    keep=()
    # the feature-lane letters are one file each in ci/netlab/feature-lanes.d/ (also read by shard.py)
    fl=(); for f in ci/netlab/feature-lanes.d/?; do fl+=("$(basename "$f")"); done
    for s in "$@"; do
      isf=0; for l in "${fl[@]}"; do case "$s" in */lane-$l-*) isf=1 ;; esac; done
      [ "$isf" = 1 ] || keep+=("$s")
    done
    set -- "${keep[@]}"
  fi
fi

# NETLAB_BIN_DIR: use already-built patronus-cli + patronus-web from there.
BIN=${NETLAB_BIN_DIR:-}
if [ -z "$BIN" ]; then
  cargo build -p patronus-cli -p patronus-web -p patronus-dashboard --bins
  BIN=target/debug
fi
cp "$BIN/patronus-cli" "$OUT/patronus"
cp "$BIN/patronus-web" "$OUT/patronus-web"
# lane K (SD-WAN edge) runs a real dashboard
[ -f "$BIN/patronus-dashboard" ] && cp "$BIN/patronus-dashboard" "$OUT/patronus-dashboard"
for s in "$@"; do cp "$s" "$OUT/"; done
mkdir -p "$OUT/gentoo/net-firewall"
cp -r gentoo/net-firewall/patronus-wan-fence "$OUT/gentoo/net-firewall/"
bash ci/netlab/ha-leases-test.sh
python3 ci/netlab/ha-observer-test.py
cp ci/netlab/lib.sh ci/netlab/netlab-deps.sh "$OUT/"
# files a scenario needs inside the container: one ci/netlab/needs.d/<name>.copy per file (its repo path, one line), so adding a
# scenario that needs a helper touches no shared file. A listed file that is missing, or a *.copy with no path, fails the run (cp / test).
for f in ci/netlab/needs.d/*; do
  case "$f" in *.copy) ;; *) echo "netlab: $f is not a *.copy file, so nothing would copy it"; exit 1 ;; esac
  src=$(head -n1 "$f")
  [ -n "$src" ] && [ -f "$src" ] || { echo "netlab: $f names no existing file ('$src')"; exit 1; }
  cp "$src" "$OUT/"
done
# lane Y (lane-y-acme.sh): the Pebble ACME test server and its challenge test server. Their binaries come out of the
# official images (static Go programs, /app), or from NETLAB_PEBBLE_DIR (pebble, pebble-challtestsrv, pebble-config.json).
case " $* " in
  *lane-y-*)
    mkdir -p "$OUT/pebble"
    if [ -n "${NETLAB_PEBBLE_DIR:-}" ]; then
      cp "$NETLAB_PEBBLE_DIR"/pebble "$NETLAB_PEBBLE_DIR"/pebble-challtestsrv "$NETLAB_PEBBLE_DIR"/pebble-config.json "$OUT/pebble/"
    else
      for img in pebble pebble-challtestsrv; do
        pc=$(docker create --platform "$(case "$(uname -m)" in x86_64) echo linux/amd64 ;; *) echo linux/arm64 ;; esac)" "ghcr.io/letsencrypt/$img:latest")
        docker cp "$pc:/app" "$OUT/pebble/$img"
        [ "$img" = pebble ] && docker cp "$pc:/test/config/pebble-config.json" "$OUT/pebble/"
        docker rm "$pc" >/dev/null
      done
    fi
    chmod +x "$OUT/pebble/pebble" "$OUT/pebble/pebble-challtestsrv"
    ;;
esac
cp -r ci/netlab/fixtures "$OUT/"
# upgrade-config-merge.sh: the shipped config templates and the image ebuild whose merge shell it runs
mkdir -p "$OUT/src/gentoo/net-firewall/patronus/files" "$OUT/src/gentoo/live-iso/project/image"
cp gentoo/net-firewall/patronus/files/patronus.toml gentoo/net-firewall/patronus/files/web-auth.toml "$OUT/src/gentoo/net-firewall/patronus/files/"
mkdir -p "$OUT/src/crates/patronus-config/tests/fixtures"
cp crates/patronus-config/tests/fixtures/patronus-shipped-before.toml crates/patronus-config/tests/fixtures/web-auth-shipped-before.toml "$OUT/src/crates/patronus-config/tests/fixtures/"
cp gentoo/live-iso/project/image/patronus-image.ebuild "$OUT/src/gentoo/live-iso/project/image/"
OLD_ENV=
if [ -n "${PATRONUS_OLD_DIR:-}" ]; then
  mkdir -p "$OUT/old"
  cp "$PATRONUS_OLD_DIR/patronus" "$PATRONUS_OLD_DIR/patronus-web" "$OUT/old/"
  [ -f "$PATRONUS_OLD_DIR/version" ] && cp "$PATRONUS_OLD_DIR/version" "$OUT/old-version"
  OLD_ENV="export PATRONUS_OLD_BIN=/t/old/patronus PATRONUS_OLD_WEB=/t/old/patronus-web"
fi
names=$(for s in "$@"; do basename "$s"; done | tr '\n' ' ')

cat > "$OUT/inner.sh" <<INNER
set -euo pipefail
# The packages, parked binaries and Playwright Firefox the scenarios need: already in the image when NETLAB_IMAGE is
# the prebuilt netlab base image (ci/netlab/netlab-image.sh; /etc/netlab-deps.done marks it), else installed now.
[ -f /etc/netlab-deps.done ] || bash /t/netlab-deps.sh
export NETLAB_POWER_CUTS=${NETLAB_POWER_CUTS:-4}
$OLD_ENV
echo "--- netlab container: \$(uname -m), kernel \$(uname -r)"
grep Cap /proc/self/status
ip netns add probe && ip netns del probe && echo "network namespaces: ok"
cd /t
# scenarios share this container: leave nothing of the previous one behind
# (lanes J/K stop their own daemons but not the lib.sh DNS/HTTP helpers)
scrub() { pkill -f 'nl-dnsmasq.pid' 2>/dev/null || true; pkill -f '/t/(nl|lb)-[a-z0-9]+[.]py' 2>/dev/null || true; pkill -x 'suricata|watchfrr|bgpd|ospfd|zebra|staticd|mgmtd|xl2tpd|softflowd|igmpproxy|tayga|unbound|rsyslogd|patronus-web|patronus-dashboard|charon-systemd|dhcpcd|dhcpd|radvd' 2>/dev/null || true; rm -f /tmp/charon-rtr.pid /run/charon.vici /run/charon-client.vici; for n in \$(ip netns list | cut -d' ' -f1); do ip netns del "\$n" 2>/dev/null || true; done; sleep 1; }
# Run EVERY scenario even when one fails (one failing scenario used to hide
# all the ones after it) and fail the job at the end listing each failure.
failed=""; passed=0
for s in $names; do
  scrub; echo "##### \$s"; start=\$(date +%s)
  if bash "/t/\$s"; then
    passed=\$((passed + 1)); echo "##### \$s passed in \$((\$(date +%s) - start)) s"
  else
    rc=\$?; failed="\$failed \$s"; echo "##### \$s FAILED (exit \$rc) after \$((\$(date +%s) - start)) s"
  fi
done
echo "##### netlab summary: \$passed passed, \$(echo \$failed | wc -w) failed"
if [ -n "\$failed" ]; then
  for f in \$failed; do echo "##### FAILED: \$f"; done
  exit 1
fi
INNER

case "$(uname -m)" in
  x86_64) PLATFORM=linux/amd64 ;;
  aarch64|arm64) PLATFORM=linux/arm64 ;;
  *) echo "unsupported build arch $(uname -m)"; exit 1 ;;
esac
# /dev/ppp lets the lane C test run a real PPPoE session (pppd needs it);
# fall back to no device on a host without the ppp driver.
# --device paths are resolved by the docker daemon on the HOST, so do not test
# for them inside this (job) container: a runner job container usually has no
# /dev/ppp even though the host does (create falls back below if it lacks it)
DEVS=(--device /dev/ppp --device /dev/net/tun)
# `docker create` accepts --device for a node that does not exist; the daemon only fails at
# `docker start` ("error gathering device information while adding custom device /dev/ppp"),
# which `docker start -a || true` hid behind exit 128 (run 1002, job on a runner whose host had
# not loaded ppp_generic). Probe the devices the way the real container will use them; if a node
# is missing, load the driver and create the node on the HOST from a throwaway privileged
# container (same nsenter trick as the Docker Desktop fstrim step), and probe again.
devs_ok() {
  docker run --rm ${DEVS[@]+"${DEVS[@]}"} --entrypoint true "$IMAGE" >/dev/null 2>&1
}
ensure_devices() {
  devs_ok && return 0
  echo "netlab: the host lacks /dev/ppp or /dev/net/tun for the container; loading the drivers on the host"
  docker run --rm --privileged --pid=host --entrypoint sh "$IMAGE" -c \
    'nsenter --target 1 --mount --uts --ipc --net -- sh -c "modprobe ppp_generic; modprobe pppoe; modprobe tun; [ -c /dev/ppp ] || mknod /dev/ppp c 108 0; [ -c /dev/net/tun ] || { mkdir -p /dev/net; mknod /dev/net/tun c 10 200; }"' 2>&1 || true
  if devs_ok; then echo "netlab: /dev/ppp and /dev/net/tun are available now"; return 0; fi
  echo "netlab: /dev/ppp or /dev/net/tun still missing on this runner host (no ppp/tun driver for its kernel): the scenarios that need them will fail"
  DEVS=()
}
create() {
  # nofile=1073741816 = what docker gives containers on a systemd host with LimitNOFILE=infinity (lab CI guests):
  # every runner now tests that case, lib.sh lowers the limit for the daemons it starts
  docker create --name "$C" --platform "$PLATFORM" \
    --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN ${DEVS[@]+"${DEVS[@]}"} "$@" \
    --security-opt apparmor=unconfined --security-opt systempaths=unconfined \
    --ulimit nofile=1073741816:1073741816 \
    --memory 2g --memory-swap 2g --cpus 2 ${NETLAB_DOCKER_ARGS:-} -w /t "$IMAGE" bash /t/inner.sh >/dev/null
}
run_container() {
  # a docker create that fails for a moment (daemon busy, a name still being released) used to drop
  # /dev/ppp silently and fail lane-c-interfaces much later with "Couldn't open the /dev/ppp device":
  # retry, show docker's own error, and only then fall back to no devices. Every try has its OWN name: `docker rm -f` of the old one
  # can return before the name is free ("Conflict. The container name ... is already in use", Netlab shard 6/6, 2026-12-28).
  local try cerr="" base=$C
  for try in 1 2 3; do
    C="$base-t$try"
    if cerr=$(create 2>&1); then break; fi
    docker rm -fv "$C" >/dev/null 2>&1 || true
    if [ "$try" = 3 ]; then
      echo "netlab: could not pass /dev/ppp and /dev/net/tun to the container after 3 tries: $cerr"
      DEVS=(); C="$base-t4"
      create || { echo "##### netlab summary: 0 passed, 1 failed (FAILED: the lab container could not be created at all: $(create 2>&1 | tail -n1))"; exit 1; }
    fi
    sleep 5
  done
  docker cp "$OUT/." "$C:/t/"
  docker start -a "$C" 2>&1 | tee -a "$LOG" || true
  rc=$(docker inspect -f '{{.State.ExitCode}}' "$C")
}
. ci/netlab/run-exit-reason.sh
ensure_devices
run_container
# Exit 137 = SIGKILL. When it was the kernel's OOM killer (the 2g cap) that is
# a real problem and says so; when something outside killed the container (a
# runner restart, another job's cleanup of "orphan" containers) nothing is
# wrong with the code under test: run everything once more.
if [ "$rc" = 137 ]; then
  if [ "$(docker inspect -f '{{.State.OOMKilled}}' "$C")" = true ]; then
    echo "netlab: the container was killed by the OOM killer (memory cap 2g): a scenario or the build leaks memory"
  else
    echo "netlab: the container was killed from outside (exit 137, not OOM); running all scenarios once more"
    # the killed container may still be mid-removal (the thing that killed it
    # is often a cleanup of "orphans"), so the old name can stay taken for a
    # while: the second run gets a fresh name (cleanup removes both)
    docker rm -fv "$C" >/dev/null 2>&1 || true
    : >"$LOG"   # the reason below is about the second run only
    run_container
  fi
fi
# the LAST line says why when the exit is not zero and no scenario failed (before: "FAILED: none" in a summary, run 67312)
if [ "$rc" != 0 ]; then
  oom=$(docker inspect -f '{{.State.OOMKilled}}' "$C" 2>/dev/null || echo false)
  gone=no; docker inspect "$C" >/dev/null 2>&1 || gone=yes   # the cleanup of this script has not run yet: a missing container was removed by someone else
  trap - ERR
  netlab_exit_reason "$rc" "$LOG" "$oom" "$C" "$gone"
fi
exit "$rc"
