#!/usr/bin/env bash
# build-patronus-cli.sh [OUT]: builds patronus-cli with the router feature set of the embedded image (stage-patronus.sh FEATURES) in
# the CI base image and copies the binary to OUT (default: ${RUNNER_TEMP:-/tmp}/patronus-cli). For ap-event's l2-nudge in the hwsim
# proof (tests/active-steer-hwsim.sh, PATRONUS_CLI=...): a glibc build is fine there, the hwsim container is Debian trixie (older glibc
# than the base image, but the binary needs no newer symbols; libssl3t64 is installed there). Uses the host docker (the job
# container has the socket, like ci-docker.sh); the cargo target dir is a named volume so a rebuild is incremental.
set -euo pipefail
cd "$(dirname "$0")/../../../.."
OUT=${1:-${RUNNER_TEMP:-/tmp}/patronus-cli}
IMAGE=${CI_BASE_IMAGE:-git.canutethegreat.com/canutethegreat/patronus-ci-base:latest}
FEATURES=$(sed -n 's/^FEATURES=\${CLI_FEATURES:-\([^}]*\)}.*/\1/p' ci/embedded-aarch64/ax1800/stage-patronus.sh)
[ -n "$FEATURES" ] || { echo "FAIL: no FEATURES line in ci/embedded-aarch64/ax1800/stage-patronus.sh"; exit 1; }
SUDO=; [ "$(id -u)" = 0 ] || SUDO=sudo
DOCKER="${DOCKER:-$SUDO docker}"
# $$ is the PID inside the JOB container (a low number, the same in every job on this docker host): two jobs at once collided on the name
# ("container name patronus-cli-build-187 is already in use", runs 12282, 13232). A random suffix per run.
C=patronus-cli-build-$$-$(od -An -N6 -tx1 /dev/urandom | tr -d " \n")
trap '$DOCKER rm -fv "$C" >/dev/null 2>&1 || true' EXIT
$DOCKER pull -q "$IMAGE" >/dev/null 2>&1 || true
$DOCKER volume create patronus-cli-hwsim-target >/dev/null
$DOCKER run -d --name "$C" --memory "${BUILD_MEM:-12g}" -v patronus-cli-hwsim-target:/target -e CARGO_TARGET_DIR=/target -e CARGO_INCREMENTAL=0 "$IMAGE" sleep infinity >/dev/null
tar --exclude=.git --exclude=target -cf - . | $DOCKER exec -i "$C" sh -c 'mkdir -p /src && tar -xf - -C /src'
echo "== cargo build patronus-cli ($FEATURES)"
# The binary only runs ap-event's l2-nudge in the hwsim proof, so the release profile's fat LTO + 1 codegen unit is not needed: it took
# 47 min and was SIGKILLed at the 12 GB cap (run 11854, rustc signal 9). Thin profile via env, no change to the shipped release profile.
# build + copy under one flock on the shared target volume: two jobs at once must not swap the binary between build and copy.
$DOCKER exec -w /src -e CARGO_PROFILE_RELEASE_LTO=off -e CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 -e CARGO_PROFILE_RELEASE_OPT_LEVEL=1 "$C" \
  flock /target/.build.lock sh -ec 'cargo build -j"$1" --release -p patronus-cli --no-default-features --features "$2"; cp /target/release/patronus-cli /tmp/patronus-cli.out' _ "${BUILD_JOBS:-4}" "$FEATURES"
$DOCKER cp "$C:/tmp/patronus-cli.out" "$OUT"
chmod 755 "$OUT"; ls -l "$OUT"
