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
C=patronus-cli-build-$$
trap '$DOCKER rm -fv "$C" >/dev/null 2>&1 || true' EXIT
$DOCKER pull -q "$IMAGE" >/dev/null 2>&1 || true
$DOCKER volume create patronus-cli-hwsim-target >/dev/null
$DOCKER run -d --name "$C" --memory "${BUILD_MEM:-12g}" -v patronus-cli-hwsim-target:/target -e CARGO_TARGET_DIR=/target -e CARGO_INCREMENTAL=0 "$IMAGE" sleep infinity >/dev/null
tar --exclude=.git --exclude=target -cf - . | $DOCKER exec -i "$C" sh -c 'mkdir -p /src && tar -xf - -C /src'
echo "== cargo build patronus-cli ($FEATURES)"
$DOCKER exec -w /src "$C" cargo build -j"${BUILD_JOBS:-4}" --release -p patronus-cli --no-default-features --features "$FEATURES"
$DOCKER cp "$C:/target/release/patronus-cli" "$OUT"
chmod 755 "$OUT"; ls -l "$OUT"
