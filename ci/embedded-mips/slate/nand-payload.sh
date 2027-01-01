#!/bin/bash
# nand-payload.sh: INSIDE the embedded builder image (pembed-slate-img:ci, as nor-ci.sh): cross-build the multi-call patronus-cli of the GL-AR750S NAND tier
# (the image's feature set WITH `certs`, not the 16 MiB NOR one), pack it as the package payload of the lane mips/ar750s and publish it (docs 14.8).
#   nand-payload.sh [publish]       without `publish` it only builds and packs (ci-out/router-payload)
# The version is the Cargo version + the COMMIT time (router-payload.sh version), the same rule as the GL-AX1800 payload. Env: UPDATE_PUBLISH_TOKEN + RELEASE_SIGNING_KEY (publish; the package is signed by the release key, the lane refuses an unsigned one),
# NAND_PAYLOAD_OUT (default /out/router-payload). A missing token publishes nothing and is not an error (router-payload.sh).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); SRC=$(cd "$HERE/../../.." && pwd)
# a scheduled run on main that cannot publish fails at once (after a multi-hour build it would only fail at the end): same rule as router-payload.sh
if [ "${1:-}" = publish ] && { [ -z "${UPDATE_PUBLISH_TOKEN:-}" ] || [ -z "${RELEASE_SIGNING_KEY:-}" ]; } && [ "${GITHUB_EVENT_NAME:-}" = schedule ] && [ "${GITHUB_REF:-}" = refs/heads/main ]; then
  echo "nand-payload: FAILING: the scheduled run on main must publish and UPDATE_PUBLISH_TOKEN or RELEASE_SIGNING_KEY is not set" >&2; exit 1; fi
mkdir -p /w /out; rm -rf /w/src; mkdir -p /w/src; tar cf - -C "$SRC" --exclude=./target --exclude=./.git . | tar xf - -C /w/src
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-/out/target-s}
export CLI_FEATURES=${NAND_PAYLOAD_FEATURES:-nftables,cli,dhcp-server,dns-server,uci-import,web-multicall,certs}
bash "$HERE/stage-patronus.sh"
bin=$CARGO_TARGET_DIR/mips-unknown-linux-musl/release/patronus-cli
[ -s "$bin" ] || { echo "nand-payload: no binary at $bin"; exit 1; }
hdr=$(readelf -h "$bin"); case "$hdr" in *MIPS*) ;; *) echo "nand-payload: $bin is not a MIPS binary"; exit 1;; esac
out=${NAND_PAYLOAD_OUT:-/out/router-payload}
ver=$(bash "$SRC/ci/embedded-common/router-payload.sh" pack ar750s "$bin" "$out")
echo "nand-payload: packed patronus-router-ar750s-$ver.tar.xz ($(stat -c %s "$out/patronus-router-ar750s-$ver.tar.xz") bytes)"
[ "${1:-}" != publish ] || bash "$SRC/ci/embedded-common/router-payload.sh" publish ar750s "$out/patronus-router-ar750s-$ver.tar.xz" "$ver"
